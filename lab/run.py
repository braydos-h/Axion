#!/usr/bin/env python3
"""Developer-only two-VPS lab orchestrator for Axion 2.0.

Run from the repository (Windows PowerShell wrapper: lab/run.ps1):
  python lab/run.py --suite smoke --action all
  python lab/run.py --suite full --action run --resume
Actions: preflight, deploy, run, collect, replay, compare, verify-cleanup, cleanup, all
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
REMOTE_BASE = "/opt/axion-lab"
TOOLS_REMOTE = REMOTE_BASE + "/tools"
DEFAULT_HOSTS = "vps,oracle"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


PROXY_FAMILIES = {"socks4", "socks5", "http_connect", "vless_plaintext"}


def expected_default_drop(case):
    return (case.get("family") in PROXY_FAMILIES
            and str(case.get("expected_action", "")).startswith("drop"))


def _confusion_metrics(cases):
    """Compute default-block confusion, abstention, timing and transfer metrics."""
    tp = fp = tn = fn = 0
    abstained = total_for_abstention = 0
    detection_latencies = []
    enforcement_latencies = []
    auto_blocked_expected = unintended_blocks = 0
    for c in cases:
        family = c.get("family") or ""
        if family == "vless_reality_vision":
            continue
        expected_drop = expected_default_drop(c)
        flow = c.get("flow") or {}
        observed_drop = bool(flow.get("action") in ("drop", "reject"))
        if expected_drop and observed_drop:
            tp += 1
        elif expected_drop and not observed_drop:
            fn += 1
        elif not expected_drop and observed_drop:
            fp += 1
        else:
            tn += 1
        if c.get("auto_blocked"):
            if expected_drop:
                auto_blocked_expected += 1
            else:
                unintended_blocks += 1
        if c.get("expected_protocol_present") is None:
            abstained += 1
        total_for_abstention += 1
        started = flow.get("started_ms")
        finding = flow.get("first_finding_ms")
        decision = flow.get("first_decision_ms")
        if isinstance(started, (int, float)):
            if isinstance(finding, (int, float)) and finding >= started:
                detection_latencies.append(float(finding - started))
            if observed_drop and isinstance(decision, (int, float)) and decision >= started:
                enforcement_latencies.append(float(decision - started))
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
    fpr = fp / (fp + tn) if (fp + tn) else None

    def avg(values):
        return round(sum(values) / len(values), 3) if values else None

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": fpr,
        "abstentions": abstained,
        "abstention_rate": (abstained / total_for_abstention) if total_for_abstention else None,
        "auto_blocked_expected": auto_blocked_expected,
        "unintended_block": unintended_blocks,
        "time_to_detection_ms": {
            "count": len(detection_latencies),
            "mean": avg(detection_latencies),
            "max": max(detection_latencies) if detection_latencies else None,
        },
        "time_to_enforcement_ms": {
            "count": len(enforcement_latencies),
            "mean": avg(enforcement_latencies),
            "max": max(enforcement_latencies) if enforcement_latencies else None,
        },
        "note": "synthetic/real lab sessions only; small sample; not Internet-wide accuracy",
    }


def evaluate_cases(cases):
    """Derive passive family counters and the default-block confusion matrix
    from sanitized case records (same definitions as vps_lab.py)."""
    fam = {}
    for c in cases:
        family = c.get("family") or "unknown"
        f = fam.setdefault(family, {
            "total": 0, "expected_protocol_present": 0, "origin_success": 0,
            "client_success": 0, "auto_blocked_expected": 0,
            "unintended_block": 0, "abstentions": 0, "labels": {},
        })
        f["total"] += 1
        if c.get("expected_protocol_present"):
            f["expected_protocol_present"] += 1
        if c.get("origin_success"):
            f["origin_success"] += 1
        if c.get("client_success"):
            f["client_success"] += 1
        expected_drop = expected_default_drop(c)
        if c.get("auto_blocked"):
            if expected_drop:
                f["auto_blocked_expected"] += 1
            else:
                f["unintended_block"] += 1
        if family != "vless_reality_vision" and c.get("expected_protocol_present") is None:
            f["abstentions"] += 1
    # Separately report calibration and held-out cohorts; the classifier is
    # not trained on either, but keeping the splits explicit prevents
    # reusing the same session as both calibration and held-out evidence.
    splits = {}
    for split in ("calibration", "held_out"):
        cohort = [c for c in cases if c.get("dataset_split") == split]
        if cohort:
            splits[split] = {"cases": len(cohort), **_confusion_metrics(cohort)}
    return {
        "families": fam,
        "binary_default_block": _confusion_metrics(cases),
        "dataset_splits": splits,
        "dataset_split_note": "Alternating deterministic case assignment; no training was performed on either cohort; metrics are reported separately so sessions are not reused across calibration and held-out evaluation.",
    }


def normalize_full_extension(fe):
    if not isinstance(fe, dict):
        return fe
    fe = dict(fe)
    counts = fe.get("counts") or {}
    targets = fe.get("targets") or {}
    try:
        p0_target = int(targets.get("p0_per_family", 100))
        benign_target = int(targets.get("benign", 3000))
    except (TypeError, ValueError):
        p0_target, benign_target = 100, 3000
    p0_families = ("socks5", "socks4", "http_connect", "http_proxy", "https_proxy", "vless_plaintext", "vless_reality")
    p0_detail = {fam: int(counts.get(fam, 0) or 0) >= p0_target for fam in p0_families}
    benign_sessions = sum(int(counts.get(k, 0) or 0) for k in ("baseline_http", "baseline_https", "baseline_dns"))
    benign_met = benign_sessions >= benign_target
    targets_met = all(p0_detail.values()) and benign_met
    fe["targets"] = {"p0_per_family": p0_target, "benign": benign_target}
    fe["targets_met"] = targets_met
    fe["targets_met_detail"] = {"p0_per_family": p0_detail, "benign": benign_met, "benign_sessions": benign_sessions}
    if targets_met:
        fe["shortfall_note"] = "Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage)."
    else:
        missing_p0 = [fam for fam, ok in p0_detail.items() if not ok]
        fe["shortfall_note"] = "Shortfall versus requested targets: p0 missing=%s; benign=%d/%d." % (
            missing_p0, benign_sessions, benign_target)
    return fe


def run(cmd, timeout=120, check=False, input_text=None):
    p = subprocess.run(cmd, input=input_text, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError("command failed (%s): %s\n%s\n%s" % (p.returncode, " ".join(cmd), p.stdout[-1500:], p.stderr[-1500:]))
    return p


class Completed:
    def __init__(self, returncode, stdout, stderr):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def ssh(host, script, timeout=180, check=False):
    # Send LF bytes explicitly: Windows text-mode stdin would translate to CRLF.
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", host, "bash -s"],
        input=script.replace("\r\n", "\n").encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    res = Completed(p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))
    if check and res.returncode != 0:
        raise RuntimeError("ssh script failed (%s) on %s: %s\n%s" % (res.returncode, host, res.stdout[-1500:], res.stderr[-1500:]))
    return res


def linux_path(path):
    s = str(pathlib.Path(path).resolve())
    if os.name == "nt" and len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return "/mnt/%s%s" % (drive, rest)
    return s


def exec_linux_binary(binary, args, timeout=60):
    if os.name == "nt":
        cmd = ["wsl.exe", "-d", "Ubuntu", "--", linux_path(binary)] + [str(a) for a in args]
    else:
        cmd = [str(binary)] + [str(a) for a in args]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return Completed(p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))


def scp_to(host, local, remote, timeout=300):
    run(["scp", "-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", str(local), "%s:%s" % (host, remote)], timeout=timeout, check=True)


def scp_from(host, remote, local, timeout=300):
    run(["scp", "-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "%s:%s" % (host, remote), str(local)], timeout=timeout, check=True)


class Orchestrator:
    def __init__(self, args):
        self.args = args
        self.suite = args.suite
        self.action = args.action
        self.run_id = args.run_id or (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:6])
        self.hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
        self.run_dir = ROOT / "lab" / "runs" / self.run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.run_dir / "state.json"
        self.state = json.loads(self.state_path.read_text()) if self.state_path.exists() else {
            "run_id": self.run_id, "suite": self.suite, "started": time.time(), "hosts": {}
        }
        if args.resume and self.state_path.exists():
            pass
        else:
            self.state.update({"run_id": self.run_id, "suite": self.suite})
        for h in self.hosts:
            self.state["hosts"].setdefault(h, {})
        self.save_state()
        self.tools_manifest = json.loads((ROOT / "lab" / "tools.json").read_text())
        self.scenarios = json.loads((ROOT / "lab" / "scenarios.json").read_text())

    def save_state(self):
        self.state_path.write_text(json.dumps(self.state, indent=2, sort_keys=True))

    def step_done(self, host, step):
        return self.state["hosts"].get(host, {}).get(step, {}).get("status") == "ok"

    def mark(self, host, step, status, **extra):
        d = self.state["hosts"].setdefault(host, {}).setdefault(step, {})
        d.update(extra)
        d["status"] = status
        d["updated"] = time.time()
        self.save_state()

    def local_axion(self):
        # Prefer native WSL release artifact if present; fallback to local target path.
        candidates = [
            pathlib.Path(self.args.axion) if self.args.axion else None,
            ROOT.parent.parent / "axion-target" / "x86_64-unknown-linux-gnu" / "release" / "axion",
        ]
        if self.args.axion:
            return pathlib.Path(self.args.axion)
        # default path inside repo supported by build helper
        p = ROOT / "lab" / "artifacts" / "axion"
        if p.exists():
            return p
        wsl = ROOT / "target" / "x86_64-unknown-linux-gnu" / "release" / "axion"
        if wsl.exists():
            return wsl
        raise RuntimeError("candidate axion binary not found; pass --axion PATH")

    # ------------------------------ preflight ------------------------------
    def preflight_host(self, host):
        script = r'''
set -u
echo "HOSTNAME=$(hostname)"
echo "ARCH=$(uname -m)"
echo "KERNEL=$(uname -r)"
echo "OS=$(. /etc/os-release; echo "$PRETTY_NAME")"
echo "MEM_MB=$(awk '/MemTotal/{printf "%d", $2/1024}' /proc/meminfo)"
echo "DISK_FREE_MB=$(df -Pm / | awk 'NR==2{print $4}')"
echo "UID=$(id -u)"
for t in ip nft ss curl openssl python3 jq; do printf 'TOOL_%s=%s\n' "$t" "$(command -v $t || echo missing)"; done
echo "XRAY_ACTIVE=$(systemctl is-active xray 2>/dev/null || echo unknown)"
echo "SSH_ACTIVE=$(systemctl is-active ssh 2>/dev/null || echo unknown)"
echo "LISTENERS_BEGIN"
ss -lntup 2>/dev/null | head -n 40
echo "LISTENERS_END"
echo "NFT_BEGIN"
nft list tables 2>/dev/null || true
echo "NFT_END"
echo "ROUTES_BEGIN"
ip route show
echo "ROUTES_END"
# harmless namespace probe (unique name) and cleanup
NS="axpf-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
if ip netns add "$NS" 2>/dev/null; then
  ip netns del "$NS" 2>/dev/null || true
  echo "NETNS=ok"
else
  echo "NETNS=fail"
fi
echo "CLOCK_SYNC=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
'''
        p = ssh(host, script, timeout=90)
        out = p.stdout
        data = {"raw_text": out, "ssh_rc": p.returncode, "stderr": p.stderr[-500:]}
        for key in ("HOSTNAME", "ARCH", "KERNEL", "OS", "MEM_MB", "DISK_FREE_MB", "UID", "XRAY_ACTIVE", "SSH_ACTIVE", "NETNS", "CLOCK_SYNC"):
            for line in out.splitlines():
                if line.startswith(key + "="):
                    data[key] = line.split("=", 1)[1].strip()
        for key in ("LISTENERS", "NFT", "ROUTES"):
            import re
            m = re.search(key + r"_BEGIN\n(.*?)\n" + key + r"_END", out, re.S)
            data[key] = m.group(1).splitlines() if m else []
        data["TOOLS"] = {}
        for line in out.splitlines():
            if line.startswith("TOOL_"):
                k, v = line[5:].split("=", 1)
                data["TOOLS"][k] = v
        local_dir = self.run_dir / host
        local_dir.mkdir(parents=True, exist_ok=True)
        (local_dir / "preflight.json").write_text(json.dumps(data, indent=2))
        failures = []
        if p.returncode != 0:
            failures.append("ssh preflight failed")
        if data.get("UID") != "0":
            failures.append("root required")
        if data.get("NETNS") != "ok":
            failures.append("network namespaces unavailable")
        for t in ("ip", "nft", "curl", "openssl", "python3"):
            if data["TOOLS"].get(t) in (None, "missing"):
                failures.append("missing tool " + t)
        if int(data.get("MEM_MB") or 0) < 600:
            failures.append("less than 600 MiB RAM")
        if int(data.get("DISK_FREE_MB") or 0) < 500:
            failures.append("less than 500 MiB free disk")
        status = "ok" if not failures else "failed"
        self.mark(host, "preflight", status, failures=failures, path=str(local_dir / "preflight.json"))
        return status == "ok", data

    def action_preflight(self):
        ok_all = True
        for h in self.hosts:
            ok, data = self.preflight_host(h)
            print("[preflight] %s: %s %s arch=%s mem=%sMB netns=%s xray=%s" % (
                h, "OK" if ok else "FAILED", data.get("OS"), data.get("ARCH"), data.get("MEM_MB"),
                data.get("NETNS"), data.get("XRAY_ACTIVE")))
            if not ok:
                ok_all = False
                print("  failures:", self.state["hosts"][h]["preflight"].get("failures"))
        return ok_all

    # ------------------------------ deploy --------------------------------
    def action_deploy(self):
        axion_local = self.local_axion()
        if not axion_local.exists():
            raise RuntimeError("axion artifact missing: %s" % axion_local)
        axion_sha = sha256_file(axion_local)
        installer_src = ROOT / "lab" / "artifacts" / "xray_reality_bootstrap_25cda28.sh"
        if not installer_src.exists():
            # fetch via WSL cache or local curl
            ref = self.tools_manifest["installer_reference"]
            installer_src.parent.mkdir(parents=True, exist_ok=True)
            run(["curl", "-fsSL", ref["url"], "-o", str(installer_src)], check=True, timeout=120)
            if sha256_file(installer_src) != ref["sha256"]:
                raise RuntimeError("installer script sha256 mismatch")
        for h in self.hosts:
            host_run = "%s/%s" % (REMOTE_BASE, self.run_id)
            script = "set -e; umask 077; mkdir -p %s %s/work %s/nft-state %s/axion-state %s; chmod 700 %s %s %s" % (
                host_run, host_run, host_run, host_run, TOOLS_REMOTE, host_run, REMOTE_BASE, TOOLS_REMOTE)
            run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", h, script], timeout=60, check=True)
            # tools manifest + scripts + binary
            scp_to(h, ROOT / "lab" / "tools.json", host_run + "/tools.json")
            scp_to(h, ROOT / "lab" / "scenarios.json", host_run + "/scenarios.json")
            scp_to(h, ROOT / "lab" / "vps_lab.py", host_run + "/vps_lab.py")
            scp_to(h, ROOT / "scripts" / "install-nfqueue.sh", host_run + "/install-nfqueue.sh")
            scp_to(h, installer_src, host_run + "/xray_reality_bootstrap_25cda28.sh")
            scp_to(h, axion_local, host_run + "/axion")
            # verify hashes on remote
            verify = (
                "set -e; cd %s; chmod 755 axion vps_lab.py install-nfqueue.sh; sha256sum axion vps_lab.py install-nfqueue.sh xray_reality_bootstrap_25cda28.sh" % host_run
            )
            pv = run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", h, verify], timeout=60, check=True)
            remote_hashes = {}
            for line in pv.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    remote_hashes[parts[1]] = parts[0]
            if remote_hashes.get("axion") != axion_sha:
                self.mark(h, "deploy", "failed", reason="axion sha256 mismatch", remote_hashes=remote_hashes)
                raise RuntimeError("axion sha256 mismatch on %s" % h)
            self.mark(h, "deploy", "ok", axion_sha256=axion_sha, remote_hashes=remote_hashes, remote_dir=host_run)
            print("[deploy] %s: OK axion sha256=%s" % (h, axion_sha))
        return True

    # ------------------------------ run -----------------------------------
    def action_run(self):
        ok_all = True
        for h in self.hosts:
            host_run = "%s/%s" % (REMOTE_BASE, self.run_id)
            role = "client-gateway+server-origin-isolated-namespaces"
            cmd = (
                "cd %s && AXION_LAB_P0_TARGET=%s AXION_LAB_BENIGN_TARGET=%s "
                "AXION_LAB_BASELINE_SETTLE_MS=%s timeout %s python3 vps_lab.py "
                "--suite %s --run-id %s --tools %s --tools-manifest %s/tools.json --axion %s/axion "
                "--nft-helper %s/install-nfqueue.sh --work %s/work --out %s/results.json"
                % (
                    host_run, self.args.p0_target, self.args.benign_target,
                    getattr(self.args, "baseline_settle_ms", 0), self.args.run_timeout,
                    self.suite, self.run_id, TOOLS_REMOTE, host_run, host_run, host_run, host_run, host_run
                )
            )
            print("[run] %s: starting %s suite..." % (h, self.suite))
            p = ssh(h, cmd, timeout=self.args.run_timeout + 60)
            local_dir = self.run_dir / h
            local_dir.mkdir(parents=True, exist_ok=True)
            (local_dir / "run.stdout.log").write_text(p.stdout)
            (local_dir / "run.stderr.log").write_text(p.stderr)
            self.mark(h, "run", "ok" if p.returncode == 0 else "failed", rc=p.returncode, role=role)
            print("[run] %s: rc=%s" % (h, p.returncode))
            if p.returncode != 0:
                ok_all = False
                print("  stderr tail:", p.stderr[-1500:])
        return ok_all

    def action_collect(self):
        ok_all = True
        for h in self.hosts:
            host_run = "%s/%s" % (REMOTE_BASE, self.run_id)
            local_dir = self.run_dir / h
            local_dir.mkdir(parents=True, exist_ok=True)
            dst = local_dir / "results.json"
            try:
                scp_from(h, host_run + "/results.json", dst)
                data = json.loads(dst.read_text())
                self.mark(h, "collect", "ok", path=str(dst), status_remote=data.get("status"), cases=len(data.get("cases", [])), cleanup=data.get("cleanup", {}).get("ok"))
                print("[collect] %s: %d cases, remote status=%s, cleanup_ok=%s" % (h, len(data.get("cases", [])), data.get("status"), data.get("cleanup", {}).get("ok")))
            except Exception as e:
                ok_all = False
                self.mark(h, "collect", "failed", error=str(e))
                print("[collect] %s: FAILED %s" % (h, e))
        return ok_all

    # ------------------------------ replay/compare -------------------------
    def action_replay(self):
        # Replay is deterministic local verification over committed fixtures; lab sessions preserve
        # sanitized flow metadata only (no raw PCAPs retained). Record exact command and digest.
        axion_local = self.local_axion()
        fixtures = sorted((ROOT / "tests" / "fixtures").glob("*.pcap"))
        replay_out = {"candidate": str(axion_local), "candidate_sha256": sha256_file(axion_local), "fixtures": [], "note": "synthetic diagnostic fixture replay (separate from real lab sessions)"}
        for f in fixtures:
            p = exec_linux_binary(axion_local, ["inspect", "--pcap", linux_path(f), "--json"], timeout=30)
            rec = {"fixture": f.name, "rc": p.returncode}
            if p.returncode == 0:
                try:
                    rep = json.loads(p.stdout)
                    rec["flows"] = len(rep.get("flows", []))
                    rec["finalized_total"] = rep.get("finalized_total")
                    rec["events"] = len(rep.get("events", []))
                    rec["protocols"] = sorted({pr for fl in rep.get("flows", []) for pr in fl.get("detected_protocols", [])})
                    rec["sha256_json"] = hashlib.sha256(json.dumps(rep.get("flow_records", []), sort_keys=True).encode()).hexdigest()
                except Exception as e:
                    rec["error"] = str(e)
            replay_out["fixtures"].append(rec)
        out = self.run_dir / "replay.json"
        out.write_text(json.dumps(replay_out, indent=2))
        # store in state
        self.state["replay"] = {"status": "ok", "path": str(out), "candidate_sha256": replay_out["candidate_sha256"]}
        self.save_state()
        print("[replay] %d fixtures replayed -> %s" % (len(fixtures), out))
        return True

    def compare_baseline(self, baseline, cand_hosts, hosts, baseline_dir=None, candidate_dir=None):
        result = {
            "baseline_run_id": baseline.get("run_id"),
            "baseline_sha256": baseline.get("candidate_sha256"),
            "baseline_axion_version": None,
            "comparison_scope": "aggregate_families",
            "families": {},
            "confusion": {},
            "improvements": [],
            "regressions": [],
            "candidate_only_scenarios": [],
            "candidate_only_families": {},
            "hosts": {},
            "notes": [
                "Baseline v1.2.0 predates structured findings; baseline scoring uses legacy detected_protocols synthesized into protocol labels only (no stage/evidence-source/timing fields exist in that binary).",
                "Baseline v1.2.0 lacks /api/v1/readiness, /api/v1/export/*, endpoint-policy and enforcement arm/disarm APIs; enforcement and endpoint-policy comparison is not available from the baseline run. Candidate enforcement evidence stands alone in the host sections.",
                "Both runs use the same topology (isolated client -> gateway -> server/origin namespaces), observation point (gateway client-facing veth), and policy profile; real lab evidence, not Internet-wide accuracy.",
            ],
        }
        base_hosts = baseline.get("hosts", {})
        agg = {"baseline": {}, "candidate": {}}
        mat = {"baseline": {"tp": 0, "fp": 0, "tn": 0, "fn": 0}, "candidate": {"tp": 0, "fp": 0, "tn": 0, "fn": 0}}
        proxy_families = {"socks4", "socks5", "http_connect", "vless_plaintext"}

        for h in hosts:
            bh = base_hosts.get(h) or {}
            ch = cand_hosts.get(h) or {}
            if result["baseline_axion_version"] is None and bh.get("axion_version"):
                raw_version = str(bh.get("axion_version"))
                result["baseline_axion_version"] = raw_version[6:].strip() if raw_version.startswith("axion ") else raw_version
            result["hosts"][h] = {
                "baseline": {
                    "status": bh.get("status"),
                    "axion_version": bh.get("axion_version"),
                    "axion_sha256": bh.get("axion_sha256"),
                    "case_count": bh.get("case_count"),
                    "enforcement": (bh.get("enforcement") or {}).get("status") or ("present" if (bh.get("enforcement") or {}).get("dry_run") else None),
                    "endpoint_policy": (bh.get("endpoint_policy") or {}).get("status") or ("present" if (bh.get("endpoint_policy") or {}).get("denied") else None),
                },
                "candidate": {
                    "status": ch.get("status"),
                    "axion_version": ch.get("axion_version"),
                    "axion_sha256": ch.get("axion_sha256"),
                    "case_count": ch.get("case_count"),
                },
            }

        # Prefer a scenario-name intersection when both runs' per-host results.json
        # are available. Expanded candidate scenarios that the baseline run never
        # executed must not look like "improvements".
        def load_cases(run_dir):
            if run_dir is None:
                return None
            loaded = {}
            for h in hosts:
                path = pathlib.Path(run_dir) / h / "results.json"
                if not path.exists():
                    return None
                loaded[h] = json.loads(path.read_text()).get("cases", [])
            return loaded

        base_cases = load_cases(baseline_dir)
        cand_cases = load_cases(candidate_dir)

        if base_cases is not None and cand_cases is not None:
            result["comparison_scope"] = "common_scenarios"

            def summarize_cases(cases_by_host):
                per = {}
                for h in hosts:
                    for c in cases_by_host.get(h, []):
                        scen = str(c.get("scenario") or c.get("family") or "unknown")
                        fam = str(c.get("family") or "")
                        ent = per.setdefault(scen, {
                            "scenario": scen, "family": fam, "total": 0,
                            "expected_protocol_present": 0, "client_success": 0,
                            "origin_success": 0, "auto_blocked_expected": 0, "unintended_block": 0,
                            "confusion": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
                        })
                        ent["total"] += 1
                        if c.get("expected_protocol_present"):
                            ent["expected_protocol_present"] += 1
                        if c.get("client_success"):
                            ent["client_success"] += 1
                        if c.get("origin_success"):
                            ent["origin_success"] += 1
                        expected_drop = expected_default_drop(c)
                        if c.get("auto_blocked"):
                            if expected_drop:
                                ent["auto_blocked_expected"] += 1
                            else:
                                ent["unintended_block"] += 1
                        if fam != "vless_reality_vision":
                            observed_drop = bool((c.get("flow") or {}).get("action") in ("drop", "reject"))
                            key = "tp" if expected_drop and observed_drop else "fn" if expected_drop else "fp" if observed_drop else "tn"
                            ent["confusion"][key] += 1
                return per

            bper = summarize_cases(base_cases)
            cper = summarize_cases(cand_cases)
            common = sorted(set(bper) & set(cper))
            b_only = sorted(set(bper) - set(cper))
            c_only = sorted(set(cper) - set(bper))
            result["common_scenario_count"] = len(common)
            result["baseline_only_scenarios"] = b_only
            result["candidate_only_scenarios"] = c_only
            result["candidate_only_case_count"] = sum(cper[s]["total"] for s in c_only)

            def add_case_stats(bucket, ent):
                b = bucket.setdefault(ent["family"], {
                    "total": 0, "expected_protocol_present": 0, "client_success": 0,
                    "origin_success": 0, "auto_blocked_expected": 0, "unintended_block": 0,
                })
                for key in ("total", "expected_protocol_present", "client_success", "origin_success", "auto_blocked_expected", "unintended_block"):
                    b[key] += ent[key]

            for scen in common:
                b = bper[scen]
                c = cper[scen]
                add_case_stats(agg["baseline"], b)
                add_case_stats(agg["candidate"], c)
                for key in ("tp", "fp", "tn", "fn"):
                    mat["baseline"][key] += b["confusion"][key]
                    mat["candidate"][key] += c["confusion"][key]

            cand_only_fams = {}
            for scen in c_only:
                ent = cper[scen]
                b = cand_only_fams.setdefault(ent["family"], {
                    "scenarios": 0, "total": 0, "expected_protocol_present": 0,
                    "client_success": 0, "origin_success": 0, "auto_blocked_expected": 0, "unintended_block": 0,
                })
                b["scenarios"] += 1
                for key in ("total", "expected_protocol_present", "client_success", "origin_success", "auto_blocked_expected", "unintended_block"):
                    b[key] += ent[key]
            result["candidate_only_families"] = cand_only_fams
            result["notes"].append(
                "Comparison is restricted to scenario names present in both runs (common=%d, baseline-only=%d, candidate-only=%d). "
                "Candidate-only expanded scenarios are reported separately in candidate_only_scenarios/candidate_only_families."
                % (len(common), len(b_only), len(c_only)))
            result["notes"].append(
                "Reported counts are sum totals across both hosts; percentages are not normalized across differing scenario sets.")
        else:
            def add_families(bucket, ev):
                for fam, stats in (ev.get("families") or {}).items():
                    b = bucket.setdefault(fam, {
                        "total": 0, "expected_protocol_present": 0, "client_success": 0,
                        "origin_success": 0, "auto_blocked_expected": 0, "unintended_block": 0,
                    })
                    for key in ("total", "expected_protocol_present", "client_success", "origin_success", "auto_blocked_expected", "unintended_block"):
                        b[key] += int(stats.get(key, 0) or 0)

            for h in hosts:
                add_families(agg["baseline"], (base_hosts.get(h) or {}).get("evaluations") or {})
                add_families(agg["candidate"], (cand_hosts.get(h) or {}).get("evaluations") or {})
            for h in hosts:
                for label, host_entry in (("baseline", base_hosts.get(h) or {}), ("candidate", cand_hosts.get(h) or {})):
                    bb = ((host_entry.get("evaluations") or {}).get("binary_default_block") or {})
                    for key in ("tp", "fp", "tn", "fn"):
                        mat[label][key] += int(bb.get(key, 0) or 0)
            result["notes"].append(
                "Per-host case files were not available for scenario-level intersection; family totals may include differing scenario sets if one run used an expanded harness.")

        families = {}
        empty_family = {"total": 0, "expected_protocol_present": 0, "client_success": 0, "origin_success": 0, "auto_blocked_expected": 0, "unintended_block": 0}
        for fam in sorted(set(agg["baseline"]) | set(agg["candidate"])):
            b = agg["baseline"].get(fam, empty_family)
            c = agg["candidate"].get(fam, empty_family)
            entry = {"baseline": b, "candidate": c,
                     "delta_expected_protocol_present": c["expected_protocol_present"] - b["expected_protocol_present"],
                     "delta_unintended_block": c["unintended_block"] - b["unintended_block"]}
            families[fam] = entry
            if entry["delta_expected_protocol_present"] > 0:
                result["improvements"].append(fam)
            if entry["delta_expected_protocol_present"] < 0:
                result["regressions"].append(fam)
        for fam in families:
            if families[fam]["delta_unintended_block"] > 0:
                result["regressions"].append("%s:unintended_block_increase" % fam)
        result["families"] = families

        for label in ("baseline", "candidate"):
            m = mat[label]
            precision = m["tp"] / (m["tp"] + m["fp"]) if (m["tp"] + m["fp"]) else None
            recall = m["tp"] / (m["tp"] + m["fn"]) if (m["tp"] + m["fn"]) else None
            f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
            result["confusion"][label] = {**m, "precision": precision, "recall": recall, "f1": f1}
        return result

    def action_compare(self):
        summary = {
            "run_id": self.run_id,
            "suite": self.suite,
            "generated": time.time(),
            "baseline": None,
            "candidate_sha256": None,
            "hosts": {},
            "scenarios_manifest": str(ROOT / "lab" / "scenarios.json"),
            "cross_host_peer_link": {
                "status": "blocked",
                "reason": "Smoke/full suites use isolated on-host network namespaces on each VPS; no private cross-host peer link was established in this cycle (oracle has an existing xray service and vps->oracle arbitrary UDP was not reachable for a peer link test). Smallest next step: stage pinned wireguard-tools and establish a dedicated WireGuard peer link between the two hosts, then run cross-host client->gateway->server->origin.",
                "isolated_on_host_both_hosts": True,
            },
        }
        all_cases = []
        for h in self.hosts:
            path = self.run_dir / h / "results.json"
            if not path.exists():
                summary["hosts"][h] = {"status": "missing"}
                continue
            data = json.loads(path.read_text())
            if summary["candidate_sha256"] is None:
                summary["candidate_sha256"] = data.get("axion_sha256")
            cases = data.get("cases", [])
            ev = evaluate_cases(cases) if cases else data.get("evaluations", {})
            summary["hosts"][h] = {
                "status": data.get("status"),
                "hostname": data.get("host"),
                "axion_version": data.get("axion_version"),
                "axion_sha256": data.get("axion_sha256"),
                "tool_versions": data.get("tool_versions"),
                "case_count": len(cases),
                "evaluations": ev,
                "full_extension": normalize_full_extension(data.get("full_extension")),
                "readiness_monitor": data.get("readiness_monitor"),
                "resources": data.get("resources"),
                "extra_proxies": data.get("extra_proxies"),
                "extra_proxies_results": data.get("extra_proxies_results"),
                "proxy_variants_results": data.get("proxy_variants_results"),
                "vless_reality_passive": data.get("vless_reality", {}).get("passive", {}),
                "endpoint_policy": data.get("endpoint_policy", {}),
                "enforcement": {
                    "status": data.get("enforcement", {}).get("status"),
                    "reason": data.get("enforcement", {}).get("reason"),
                    "dry_run": {k: v for k, v in data.get("enforcement", {}).get("dry_run", {}).items() if k != "nft_counters"},
                    "armed": {k: v for k, v in data.get("enforcement", {}).get("armed", {}).items() if k != "nft_counters"},
                    "disarm_recovery": data.get("enforcement", {}).get("disarm_recovery"),
                    "nft_rollback": data.get("enforcement", {}).get("nft_rollback"),
                },
                "trusted_context": data.get("trusted_context", {}),
                "cleanup": data.get("cleanup", {}),
                "error": data.get("error"),
                "results_path": str(path),
            }
            for c in data.get("cases", []):
                all_cases.append(c)
        # Shareable regression list with reproduction commands.
        proxy_families = {"socks4", "socks5", "http_connect", "vless_plaintext"}
        regressions = []
        for c in all_cases:
            fam = c.get("family", "")
            if c.get("expected_protocol_present") is False:
                regressions.append({
                    "kind": "expected_finding_missing",
                    "scenario": c.get("scenario"), "family": fam, "variant": c.get("variant"),
                    "session_id": c.get("session_id"),
                    "expected_outer": c.get("expected_outer"),
                    "observed_protocols": [f.get("protocol") for f in ((c.get("flow") or {}).get("findings") or [])],
                    "reproduction": "re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `%s` in lab/vps_lab.py" % c.get("scenario"),
                })
            if c.get("auto_blocked") and fam not in proxy_families and c.get("expected_action", "").startswith("allow"):
                regressions.append({
                    "kind": "unintended_auto_block",
                    "scenario": c.get("scenario"), "family": fam, "variant": c.get("variant"),
                    "session_id": c.get("session_id"),
                    "observed_action": (c.get("flow") or {}).get("action"),
                    "reproduction": "re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `%s` in lab/vps_lab.py" % c.get("scenario"),
                })
            if c.get("vmess_suspected_finding_present"):
                regressions.append({
                    "kind": "legacy_vmess_attribution",
                    "scenario": c.get("scenario"), "family": fam,
                    "session_id": c.get("session_id"),
                    "reproduction": "opaque encrypted traffic must use opaque-encrypted-stream, not vmess-suspected",
                })
            if c.get("shadowsocks_specific_finding_present"):
                regressions.append({
                    "kind": "unjustified_shadowsocks_attribution",
                    "scenario": c.get("scenario"), "family": fam,
                    "session_id": c.get("session_id"),
                    "reproduction": "no Shadowsocks-specific passive finding is claimed without differentiating evidence",
                })
            if c.get("opaque_finding_present") and c.get("auto_blocked"):
                regressions.append({
                    "kind": "opaque_stream_auto_block",
                    "scenario": c.get("scenario"), "family": fam,
                    "session_id": c.get("session_id"),
                    "reproduction": "opaque-encrypted-stream is weak evidence and must never trigger the built-in auto-block",
                })
        summary["regressions"] = regressions
        # Optional baseline comparison
        if self.args.baseline_run_id:
            bdir = ROOT / "lab" / "runs" / self.args.baseline_run_id
            bsum = bdir / "summary.json"
            if bsum.exists():
                summary["baseline"] = json.loads(bsum.read_text())
                comparison = self.compare_baseline(
                    summary["baseline"], summary["hosts"], self.hosts,
                    baseline_dir=bdir, candidate_dir=self.run_dir,
                )
                summary["baseline_comparison"] = comparison
            else:
                summary["baseline"] = {"status": "missing", "path": str(bsum), "note": "build/run baseline v1.2.0 at b8b7bd0 with the same lab suite to populate this comparison"}
        else:
            summary["baseline"] = {"status": "not_provided", "note": "No baseline run ID given. Baseline should be built from b8b7bd0 (v1.2.0) and run on the same suite; this report compares current candidate only."}
        summary_path = self.run_dir / "summary.json"
        summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True))
        cases_path = self.run_dir / "cases.jsonl"
        with open(cases_path, "w") as f:
            for c in all_cases:
                f.write(json.dumps(c, sort_keys=True) + "\n")
        # report.md
        lines = []
        lines.append("# Axion two-VPS lab report\n")
        lines.append("- Run ID: `%s`  Suite: `%s`  Candidate sha256: `%s`" % (self.run_id, self.suite, summary.get("candidate_sha256")))
        lines.append("- Scenario manifest: `lab/scenarios.json`; sanitized case records: `%s`" % cases_path.name)
        lines.append("- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)\n")
        for h in self.hosts:
            hd = summary["hosts"].get(h, {})
            lines.append("## Host `%s` (%s)\n" % (h, hd.get("hostname", "?")))
            if hd.get("status") != "completed":
                lines.append("- Status: **%s**  error: %s\n" % (hd.get("status"), hd.get("error")))
            else:
                lines.append("- Status: **completed**  Axion: %s (`%s`)" % (hd.get("axion_version"), hd.get("axion_sha256")))
                lines.append("- Tools: " + ", ".join("%s=%s" % (k, v) for k, v in (hd.get("tool_versions") or {}).items() if not k.endswith("sha256")))
                lines.append("- Cases: %d" % hd.get("case_count", 0))
                lines.append("- Cleanup ok: %s  namespaces remaining: %s  routes unchanged: %s  host nft unchanged: %s" % (
                    hd.get("cleanup", {}).get("ok"), hd.get("cleanup", {}).get("namespaces_remaining"),
                    hd.get("cleanup", {}).get("host_routes_unchanged"), hd.get("cleanup", {}).get("host_nft_tables_unchanged")))
                fe = hd.get("full_extension")
                if fe:
                    lines.append("- Full-extension counts: %s (targets: %s; targets_met=%s; note: %s)" % (
                        json.dumps(fe.get("counts", {}), sort_keys=True), json.dumps(fe.get("targets", {}), sort_keys=True),
                        fe.get("targets_met"), fe.get("shortfall_note", "")))
                ev = hd.get("evaluations", {})
                lines.append("\n### Passive protocol evaluation\n")
                lines.append("| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |")
                lines.append("|---|---:|---:|---:|---:|---:|---:|")
                for fam, stats in sorted((ev.get("families") or {}).items()):
                    lines.append("| %s | %d | %d | %d | %d | %d | %d |" % (
                        fam, stats.get("total", 0), stats.get("expected_protocol_present", 0),
                        stats.get("client_success", 0), stats.get("origin_success", 0),
                        stats.get("auto_blocked_expected", 0), stats.get("unintended_block", 0)))
                bb = ev.get("binary_default_block", {})
                lines.append("\nBinary default-block confusion matrix (direct observable proxies vs controls): TP=%s FP=%s TN=%s FN=%s precision=%s recall=%s F1=%s FPR=%s abstention_rate=%s" % (
                    bb.get("tp"), bb.get("fp"), bb.get("tn"), bb.get("fn"), bb.get("precision"), bb.get("recall"),
                    bb.get("f1"), bb.get("false_positive_rate"), bb.get("abstention_rate")))
                ttd = bb.get("time_to_detection_ms") or {}
                tte = bb.get("time_to_enforcement_ms") or {}
                lines.append("- Timing: time_to_detection_ms mean=%s max=%s (n=%s); time_to_enforcement_ms mean=%s max=%s (n=%s)" % (
                    ttd.get("mean"), ttd.get("max"), ttd.get("count"), tte.get("mean"), tte.get("max"), tte.get("count")))
                splits = ev.get("dataset_splits") or {}
                if splits:
                    lines.append("\nCalibration vs held-out cohorts (separate sessions; no training performed):\n")
                    lines.append("| Cohort | Cases | TP | FP | TN | FN | Precision | Recall | FPR | Abstention rate |")
                    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
                    for split_name in ("calibration", "held_out"):
                        sp = splits.get(split_name)
                        if not sp:
                            continue
                        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                            split_name, sp.get("cases"), sp.get("tp"), sp.get("fp"), sp.get("tn"), sp.get("fn"),
                            sp.get("precision"), sp.get("recall"), sp.get("false_positive_rate"), sp.get("abstention_rate")))
                pv = hd.get("proxy_variants_results") or {}
                if pv:
                    lines.append("\n### V2Ray/Xray/Shadowsocks real-traffic variants (sequential pairs)\n")
                    for scen, rec in sorted(pv.items()):
                        if rec.get("status") == "failed":
                            lines.append("- %s: FAILED %s" % (scen, rec.get("error")))
                        else:
                            lines.append("- %s: client_success=%s origin_success=%s findings=%s opaque=%s vmess_legacy=%s shadowsocks_specific=%s auto_blocked=%s" % (
                                scen, rec.get("client_success"), rec.get("origin_success"),
                                ",".join(rec.get("protocol_findings") or []) or "none",
                                rec.get("opaque_finding_present"), rec.get("vmess_suspected_finding_present"),
                                rec.get("shadowsocks_specific_finding_present"), rec.get("auto_blocked")))
                lines.append("\n### VLESS + REALITY + XTLS Vision — passive\n")
                vp = hd.get("vless_reality_passive", {})
                lines.append("- Sessions: %s, verified transfers: %s, VLESS identified passively: %s, abstained: %s" % (
                    vp.get("summary", {}).get("total"), vp.get("summary", {}).get("transfers_verified"),
                    vp.get("summary", {}).get("vless_identified"), vp.get("summary", {}).get("abstained")))
                lines.append("- %s" % vp.get("summary", {}).get("honest_result", ""))
                ex = hd.get("extra_proxies_results") or {}
                if ex:
                    lines.append("\n### Encrypted proxy transports (real transfer; abstain/opaque expectations)\n")
                    for scen, rec in sorted(ex.items()):
                        lines.append("- %s: client_success=%s origin_success=%s protocol_findings=%s classification=%s" % (
                            scen, rec.get("client_success"), rec.get("origin_success"),
                            ",".join(rec.get("protocol_findings") or []) or "none", rec.get("classification")))
                res = hd.get("resources") or {}
                if res:
                    lines.append("\n### Resource / latency observations\n")
                    lat = res.get("client_curl_latency_ms") or {}
                    ext_lat = res.get("full_extension_curl_latency_ms") or {}
                    lines.append("- curl latency ms (all requests, includes failures/blocks): count=%s mean=%s p50=%s p95=%s p99=%s max=%s" % (
                        lat.get("count"), lat.get("mean"), lat.get("p50"), lat.get("p95"), lat.get("p99"), lat.get("max")))
                    if ext_lat:
                        lines.append("- extension-phase curl latency ms: count=%s mean=%s p50=%s p95=%s p99=%s max=%s" % (
                            ext_lat.get("count"), ext_lat.get("mean"), ext_lat.get("p50"), ext_lat.get("p95"), ext_lat.get("p99"), ext_lat.get("max")))
                    samples = res.get("axion_process_samples") or []
                    if samples:
                        rss = [s.get("vm_rss_kb") for s in samples if isinstance(s.get("vm_rss_kb"), (int, float))]
                        hwm = [s.get("vm_hwm_kb") for s in samples if isinstance(s.get("vm_hwm_kb"), (int, float))]
                        if rss:
                            lines.append("- Axion process samples: %d; RSS MiB first/last/max=%s/%s/%s; VmHWM max MiB=%s" % (
                                len(samples), round(rss[0] / 1024, 1), round(rss[-1] / 1024, 1),
                                round(max(rss) / 1024, 1), round(max(hwm) / 1024, 1) if hwm else "n/a"))
                lines.append("\n### Known dedicated endpoint policy (separate; no protocol-detection credit)\n")
                ep = hd.get("endpoint_policy", {})
                if ep.get("status") == "unsupported_baseline":
                    lines.append("- Not supported by baseline binary: %s" % ep.get("reason", ""))
                else:
                    lines.append("- Pre-policy xray client success/origin: %s/%s" % (ep.get("pre_policy", {}).get("xray_client_success"), ep.get("pre_policy", {}).get("origin_success")))
                    lines.append("- Denied: xray client success=%s origin_success=%s transfer_prevented=%s matched_by_endpoint_policy=%s no_protocol_credit=%s" % (
                        ep.get("denied", {}).get("xray_client_success"), ep.get("denied", {}).get("origin_success"),
                        ep.get("denied", {}).get("transfer_prevented"), ep.get("denied", {}).get("matched_by_endpoint_policy"),
                        ep.get("denied", {}).get("no_protocol_detection_credit")))
                    lines.append("- Same-endpoint benign collateral: %s" % json.dumps(ep.get("denied", {}).get("benign_same_endpoint_collateral", {})))
                    lines.append("- Rollback recovered: %s" % ep.get("post_rollback", {}).get("recovered"))
                    udp_ep = ep.get("udp_transport_scope")
                    if udp_ep:
                        lines.append("- UDP endpoint policy: pre_echo=%s during_echo=%s transfer_prevented=%s tcp_control_ok=%s rollback_echo=%s counters=%s" % (
                            (udp_ep.get("pre_policy") or {}).get("echo_ok"),
                            (udp_ep.get("during_policy") or {}).get("echo_ok"),
                            udp_ep.get("transfer_prevented"),
                            (udp_ep.get("tcp_non_matching_port_control") or {}).get("client_success"),
                            (udp_ep.get("post_rollback") or {}).get("echo_ok"),
                            json.dumps(udp_ep.get("policy_list_counters") or {}, sort_keys=True)))
                lines.append("\n### Enforcement (isolated gateway namespace)\n")
                en = hd.get("enforcement", {})
                if en.get("status") == "unsupported_baseline":
                    lines.append("- Not supported by baseline binary: %s" % en.get("reason", ""))
                else:
                    lines.append("- Dry-run: client_success=%s origin_success=%s would_drop_event=%s dropped_packets=%s" % (
                        en.get("dry_run", {}).get("client_success"), en.get("dry_run", {}).get("origin_success"),
                        en.get("dry_run", {}).get("would_drop_event"), en.get("dry_run", {}).get("dropped_packets")))
                    lines.append("- Armed: client_success=%s origin_success=%s drop_verdict_issued=%s dropped_packets_delta=%s transfer_prevented=%s" % (
                        en.get("armed", {}).get("client_success"), en.get("armed", {}).get("origin_success"),
                        en.get("armed", {}).get("drop_verdict_issued"), en.get("armed", {}).get("dropped_packets_delta"),
                        en.get("armed", {}).get("transfer_prevented")))
                    lines.append("- Same-port benign control: %s" % json.dumps(en.get("armed", {}).get("same_port_benign_control", {})))
                    lines.append("- Disarm recovery: %s" % json.dumps(en.get("disarm_recovery", {})))
                    lines.append("- nft rollback: %s" % json.dumps(en.get("nft_rollback", {})))
                lines.append("\n### Trusted endpoint context (assisted, separate)\n")
                tc = hd.get("trusted_context", {})
                lines.append("- %s" % tc.get("method", ""))
                for r in tc.get("results", []):
                    lines.append("  - %s: %s" % (r.get("session_id"), r.get("status")))
                lines.append("")
        bc = summary.get("baseline_comparison")
        if bc:
            lines.append("## Baseline vs candidate\n")
            lines.append("- Baseline run: `%s` v%s sha256 `%s`" % (bc.get("baseline_run_id"), bc.get("baseline_axion_version"), bc.get("baseline_sha256")))
            lines.append("- Candidate sha256: `%s`" % summary.get("candidate_sha256"))
            lines.append("\n| Family | Baseline present / sessions | Candidate present / sessions | Delta present | Baseline unintended blocks | Candidate unintended blocks |")
            lines.append("|---|---:|---:|---:|---:|---:|")
            for fam, entry in sorted((bc.get("families") or {}).items()):
                b = entry.get("baseline", {})
                c = entry.get("candidate", {})
                lines.append("| %s | %d / %d | %d / %d | %+d | %d | %d |" % (
                    fam, b.get("expected_protocol_present", 0), b.get("total", 0),
                    c.get("expected_protocol_present", 0), c.get("total", 0),
                    entry.get("delta_expected_protocol_present", 0),
                    b.get("unintended_block", 0), c.get("unintended_block", 0)))
            lines.append("\nIntended auto-block decisions on direct-proxy sessions are tracked separately as `auto_blocked_expected` in `summary.json`; `unintended_block` counts only blocks on allow-expected controls/abstentions.")
            bm = (bc.get("confusion") or {}).get("baseline", {})
            cm = (bc.get("confusion") or {}).get("candidate", {})
            lines.append("\nBinary default-block confusion matrix (aggregate both hosts): baseline TP=%s FP=%s TN=%s FN=%s precision=%s recall=%s F1=%s; candidate TP=%s FP=%s TN=%s FN=%s precision=%s recall=%s F1=%s" % (
                bm.get("tp"), bm.get("fp"), bm.get("tn"), bm.get("fn"), bm.get("precision"), bm.get("recall"), bm.get("f1"),
                cm.get("tp"), cm.get("fp"), cm.get("tn"), cm.get("fn"), cm.get("precision"), cm.get("recall"), cm.get("f1")))
            lines.append("\n- Improvements: %s" % (", ".join(bc.get("improvements") or []) or "none"))
            lines.append("- Regressions: %s" % (", ".join(bc.get("regressions") or []) or "none"))
            if bc.get("comparison_scope") == "common_scenarios":
                lines.append("- Comparison scope: common scenarios only (%s scenarios; baseline-only %s; candidate-only %s scenarios / %s cases)." % (
                    bc.get("common_scenario_count"), len(bc.get("baseline_only_scenarios") or []),
                    len(bc.get("candidate_only_scenarios") or []), bc.get("candidate_only_case_count")))
                cof = bc.get("candidate_only_families") or {}
                if cof:
                    lines.append("\nCandidate-only expanded scenarios (not in baseline run; no baseline comparison):\n")
                    lines.append("| Family | Scenarios | Sessions | Expected finding present | Client success | Origin success | Unintended block |")
                    lines.append("|---|---:|---:|---:|---:|---:|---:|")
                    for fam, stats in sorted(cof.items()):
                        lines.append("| %s | %d | %d | %d | %d | %d | %d |" % (
                            fam, stats.get("scenarios", 0), stats.get("total", 0),
                            stats.get("expected_protocol_present", 0), stats.get("client_success", 0),
                            stats.get("origin_success", 0), stats.get("unintended_block", 0)))
            for note in bc.get("notes") or []:
                lines.append("- Note: %s" % note)
            lines.append("")
        lines.append("## Remaining failures / shortfalls\n")
        lines.append("- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.")
        full_hosts = [h for h in self.hosts if (summary["hosts"].get(h, {}) or {}).get("full_extension")]
        if self.suite == "full" and full_hosts:
            for h in full_hosts:
                fe = summary["hosts"][h]["full_extension"]
                if fe.get("targets_met"):
                    lines.append("- Host `%s` full-extension targets met: %s (bounded two-VPS matrix; reaching requested counts is not exhaustive or Internet-wide coverage)." % (
                        h, json.dumps(fe.get("counts", {}), sort_keys=True)))
                else:
                    lines.append("- Host `%s` full-extension SHORTFALL: %s vs targets %s - %s" % (
                        h, json.dumps(fe.get("counts", {}), sort_keys=True),
                        json.dumps(fe.get("targets", {}), sort_keys=True), fe.get("shortfall_note", "")))
        else:
            lines.append("- Suite `%s`: no full-extension batch (`full_extension`) was collected; requested full targets (100 P0/family, 3,000 benign) were not attempted in this suite. Treat as a coverage gap, not full coverage." % self.suite)
        regs = summary.get("regressions") or []
        lines.append("- Flagged regressions/misses: %d" % len(regs))
        for reg in regs[:25]:
            lines.append("  - %s: scenario `%s` family `%s` — %s" % (reg.get("kind"), reg.get("scenario"), reg.get("family"), reg.get("reproduction")))
        lines.append("- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.")
        if summary.get("baseline", {}).get("status") == "not_provided":
            lines.append("- Baseline comparison not provided for this report; pass `--baseline-run-id <run>` on compare.")
        report_path = self.run_dir / "report.md"
        report_path.write_text("\n".join(lines) + "\n")
        # copy sanitized derived report to lab/reports for easy evidence linking
        rep_dir = ROOT / "lab" / "reports" / self.run_id
        rep_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(summary_path), str(rep_dir / "summary.json"))
        shutil.copy2(str(cases_path), str(rep_dir / "cases.jsonl"))
        shutil.copy2(str(report_path), str(rep_dir / "report.md"))
        self.state["compare"] = {"status": "ok", "report": str(report_path), "summary": str(summary_path)}
        self.save_state()
        print("[compare] wrote %s" % report_path)
        return True

    # ------------------------------ verify-cleanup / cleanup ----------------
    def action_verify_cleanup(self):
        ok_all = True
        for h in self.hosts:
            script = r'''
set -u
echo "NETNS_BEGIN"; ip netns list 2>/dev/null || true; echo "NETNS_END"
echo "PROCS_BEGIN"; ps -eo pid,args | grep -E "axion-lab|vps_lab|axion_lab_|xray-run|sing-box-client|gost-socks" | grep -v grep || true; echo "PROCS_END"
echo "NFT_BEGIN"; nft list tables 2>/dev/null || true; echo "NFT_END"
echo "SSH=$(systemctl is-active ssh 2>/dev/null || echo unknown)"
echo "XRAY=$(systemctl is-active xray 2>/dev/null || echo unknown)"
'''
            p = ssh(h, script, timeout=60)
            local_dir = self.run_dir / h
            local_dir.mkdir(parents=True, exist_ok=True)
            (local_dir / "verify-cleanup.txt").write_text(p.stdout + "\n" + p.stderr)
            import re
            m = re.search(r"NETNS_BEGIN\n(.*?)\nNETNS_END", p.stdout, re.S)
            netns = [ln for ln in (m.group(1).splitlines() if m else []) if ln.strip()]
            m = re.search(r"PROCS_BEGIN\n(.*?)\nPROCS_END", p.stdout, re.S)
            procs = [ln for ln in (m.group(1).splitlines() if m else []) if ln.strip()]
            m = re.search(r"NFT_BEGIN\n(.*?)\nNFT_END", p.stdout, re.S)
            nft = [ln for ln in (m.group(1).splitlines() if m else []) if ln.strip()]
            pre = json.loads((local_dir / "preflight.json").read_text()) if (local_dir / "preflight.json").exists() else {}
            sx = "XRAY=" in p.stdout
            xray_line = [ln for ln in p.stdout.splitlines() if ln.startswith("XRAY=")]
            xray_active = xray_line[0].split("=", 1)[1] if xray_line else "unknown"
            ssh_line = [ln for ln in p.stdout.splitlines() if ln.startswith("SSH=")]
            ssh_active = ssh_line[0].split("=", 1)[1] if ssh_line else "unknown"
            leftovers = [ln for ln in netns if ln.startswith("ax")]
            problems = []
            if leftovers:
                problems.append("leftover namespaces: %s" % leftovers)
            if procs:
                problems.append("leftover processes: %s" % procs[:4])
            if pre.get("XRAY_ACTIVE") == "active" and xray_active != "active":
                problems.append("existing xray service no longer active")
            if ssh_active != "active":
                problems.append("ssh service not active")
            status = "ok" if not problems else "failed"
            self.mark(h, "verify-cleanup", status, problems=problems, netns=leftovers, procs=procs)
            print("[verify-cleanup] %s: %s %s" % (h, status, problems))
            if problems:
                ok_all = False
        return ok_all

    def action_cleanup(self):
        ok_all = True
        for h in self.hosts:
            host_run = "%s/%s" % (REMOTE_BASE, self.run_id)
            script = "rm -rf -- %s; if [ -d %s ]; then echo 'run dir still exists'; exit 1; fi; echo cleaned" % (host_run, host_run)
            p = ssh(h, script, timeout=60)
            status = "ok" if p.returncode == 0 else "failed"
            self.mark(h, "cleanup", status, rc=p.returncode)
            print("[cleanup] %s: %s %s" % (h, status, p.stdout.strip()))
            if p.returncode != 0:
                ok_all = False
        return ok_all

    def run_action(self, action):
        mapping = {
            "preflight": self.action_preflight,
            "deploy": self.action_deploy,
            "run": self.action_run,
            "collect": self.action_collect,
            "replay": self.action_replay,
            "compare": self.action_compare,
            "verify-cleanup": self.action_verify_cleanup,
            "cleanup": self.action_cleanup,
        }
        if action == "all":
            ok = True
            for step in ("preflight", "deploy", "run", "collect", "replay", "compare", "verify-cleanup", "cleanup"):
                if self.args.resume and step in ("preflight", "deploy", "run", "collect") and all(self.step_done(h, step) for h in self.hosts):
                    print("[%s] resuming: already done for all hosts" % step)
                    continue
                try:
                    res = mapping[step]()
                except Exception as e:
                    print("[%s] FAILED: %s" % (step, e))
                    res = False
                ok = ok and bool(res)
            return ok
        if self.args.resume and action in ("preflight", "deploy", "run", "collect") and all(self.step_done(h, action) for h in self.hosts):
            print("[%s] resuming: already done for all hosts" % action)
            return True
        try:
            return mapping[action]()
        except Exception as e:
            print("[%s] FAILED: %s" % (action, e))
            return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--action", choices=["preflight", "deploy", "run", "collect", "replay", "compare", "verify-cleanup", "cleanup", "all"], default="all")
    ap.add_argument("--suite", choices=["smoke", "full"], default="smoke")
    ap.add_argument("--run-id", default="")
    ap.add_argument("--hosts", default=DEFAULT_HOSTS)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--axion", default="")
    ap.add_argument("--baseline-run-id", default="")
    ap.add_argument("--p0-target", default=os.environ.get("AXION_LAB_P0_TARGET", "20"))
    ap.add_argument("--benign-target", default=os.environ.get("AXION_LAB_BENIGN_TARGET", "200"))
    ap.add_argument("--baseline-settle-ms", type=int, default=int(os.environ.get("AXION_LAB_BASELINE_SETTLE_MS", "0")),
                    help="extra settle window before flow queries for pre-2.0 baseline runs (default 0)")
    ap.add_argument("--run-timeout", type=int, default=int(os.environ.get("AXION_LAB_RUN_TIMEOUT", "900")))
    args = ap.parse_args()
    orch = Orchestrator(args)
    ok = orch.run_action(args.action)
    print("run_id=%s state=%s" % (orch.run_id, orch.state_path))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
