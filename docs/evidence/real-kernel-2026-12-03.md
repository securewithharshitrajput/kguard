# Real-kernel validation evidence — captured 2026-12-03
# Host: Fedora 44, kernel 7.3.4-200.fc44.x86_64, AMD Ryzen 5 5600H (12 CPU)
# Source: sudo -E ./test/e2e/real_kernel_attack_matrix.sh  ->  /var/log/kguard.jsonl
# This is a committed, sanitized excerpt; the full log is gitignored (*.jsonl).

## Distinct rules that fired on the live kernel (rule/severity/mitre):
"rule":"bpf-syscall-activity","severity":"high","mitre":"T1562.001"
"rule":"connect-to-mining-pool-port","severity":"medium","mitre":"T1496"
"rule":"exec-from-tmp","severity":"high","mitre":"T1059"
"rule":"ld-preload-hijack","severity":"high","mitre":"T1574.006"
"rule":"outbound-port-scan","severity":"high","mitre":"T1046"
"rule":"priv-escalation-setuid-root","severity":"high","mitre":"T1548"
"rule":"ptrace-credential-theft","severity":"high","mitre":"T1055.008"
"rule":"read-etc-shadow","severity":"critical","mitre":"T1003.008"
"rule":"selfprotect-bpf-tamper","severity":"critical","mitre":"T1562.001"
"rule":"shell-makes-network-connection","severity":"high","mitre":"T1059.004"
"rule":"telemetry-gap","severity":"high","mitre":"T1562"
"rule":"tmp-exec-then-external-connect","severity":"critical","mitre":"T1059"

## Total alert records: 106

## Sample enriched alert (read-etc-shadow) with ancestry + audit chain:
{
    "seq": 1346,
    "prev_hash": "282c42526699a96dad68759e5d2c36677f13f6e5bcf20bc90153c2423d8b0f7e",
    "hash": "9cd3e4b173a762942002da27c1dfa578ae6d29ed24b665416b7786c6b64c0fb4",
    "payload": {
        "time": "2026-12-03T11:08:06Z",
        "rule": "read-etc-shadow",
        "severity": "critical",
        "mitre": "T1003.008",
        "compliance": [
            "CIS-5.7.3",
            "NSA-CISA-CredAccess",
            "PCI-DSS-11.5"
        ],
        "description": "A non-system process opened /etc/shadow (credential dumping).",
        "explanation": "Process \"cat\" (pid=85036, parent=\"runuser\", user=\"harry\") accessed file \"/etc/shadow\". Lineage: sudo -> bash -> runuser -> cat. MITRE ATT&CK: T1003.008. Compliance controls: CIS-5.7.3, NSA-CISA-CredAccess, PCI-DSS-11.5. Rule \"read-etc-shadow\" (critical): A non-system process opened /etc/shadow (credential dumping). Observed downstream touches: 5 artifact(s).",
        "event": {
            "Kind": "file",
            "Pid": 85036,
            "Ppid": 85033,
            "Uid": 1000,
            "Gid": 1000,
            "TsNs": 20864692684193,
            "Comm": "cat",
            "Filename": "/etc/shadow",
            "Username": "harry",
            "ParentComm": "runuser",
            "Ancestry": [
                "runuser",
                "bash",
                "sudo"
            ]
        }
    }
}

## Loss-honesty proof (telemetry-gap + backpressure):
{
    "seq": 2257,
    "prev_hash": "c066d5982e4f1942266579f52c2f09f1f5eea6918871f92a49a9b858e3c59f38",
    "hash": "e949e052af0dd3cd49362e93faa0e62cc2f77e9667c3e41e891e3864612ed706",
    "payload": {
        "time": "2026-12-03T11:08:07Z",
        "rule": "telemetry-gap",
        "severity": "high",
        "mitre": "T1562",
        "description": "Ring buffer dropped 534 event(s); backpressure filter_level=1.",
        "explanation": "Ring buffer dropped 534 event(s); backpressure filter_level=1.",
        "event": {
            "Kind": "telemetry_gap",
            "Pid": 0,
            "Ppid": 0,
            "Uid": 0,
            "Gid": 0,
            "TsNs": 1796296087452372810,
            "DroppedCount": 534
        }
    }
}
