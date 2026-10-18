"""A miniature ATT&CK catalogue, shaped like MITRE's STIX data, so the tests run offline."""
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import attack_audit as aa  # noqa: E402


def technique(n, tid, name, **extra):
    return {"type": "attack-pattern", "id": f"attack-pattern--00000000-0000-4000-8000-{n:012d}", "name": name,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}], **extra}


CATALOGUE = {"type": "bundle", "objects": [
    {"type": "x-mitre-collection", "x_mitre_version": "19.0"},
    technique(1, "T1059", "Command and Scripting Interpreter"),
    technique(2, "T1059.001", "PowerShell"),
    technique(3, "T1059.003", "Windows Command Shell"),
    technique(4, "T1059.007", "JavaScript"),
    technique(5, "T1204", "User Execution"),
    technique(6, "T1204.001", "Malicious Link"),
    technique(7, "T1204.002", "Malicious File"),
    technique(8, "T1204.004", "Malicious Copy and Paste"),
    technique(9, "T1086", "PowerShell", revoked=True),
    technique(10, "T1064", "Scripting", x_mitre_deprecated=True),
    {"type": "relationship", "relationship_type": "revoked-by",
     "source_ref": "attack-pattern--00000000-0000-4000-8000-000000000009",
     "target_ref": "attack-pattern--00000000-0000-4000-8000-000000000002"},
    # a revocation chain, as in real ATT&CK: T1073 -> T1574.002 -> T1574.001
    technique(11, "T1574", "Hijack Execution Flow"),
    technique(12, "T1574.001", "DLL"),
    technique(13, "T1574.002", "DLL Side-Loading", revoked=True),
    technique(14, "T1073", "DLL Side-Loading", revoked=True),
    {"type": "relationship", "relationship_type": "revoked-by",
     "source_ref": "attack-pattern--00000000-0000-4000-8000-000000000014",
     "target_ref": "attack-pattern--00000000-0000-4000-8000-000000000013"},
    {"type": "relationship", "relationship_type": "revoked-by",
     "source_ref": "attack-pattern--00000000-0000-4000-8000-000000000013",
     "target_ref": "attack-pattern--00000000-0000-4000-8000-000000000012"},
    # synthetic: a sub-technique whose name its sibling fully contains
    technique(15, "T1999", "Example Parent"),
    technique(16, "T1999.001", "Example Thing"),
    technique(17, "T1999.002", "Example Thing Variant"),
]}

SOURCE = """The fake CAPTCHA instructed the visitor to paste a command into the Run dialog.
The pasted command started PowerShell, which installed an MSI package silently."""


def run(mappings, source=SOURCE, tmp=None):
    by_tid, replaced_by, _ = aa.load_catalogue(tmp)
    return {r["tid"]: r for r in aa.audit(mappings, by_tid, replaced_by, source)}


def catalogue(tmp_path):
    p = tmp_path / "cat.json"
    p.write_text(json.dumps(CATALOGUE), encoding="utf-8")
    return p


def m(tid, evidence=""):
    return {"tid": tid, "evidence": evidence, "label": ""}


def test_lifecycle(tmp_path):
    r = run([m("T9999"), m("T1086"), m("T1064")], tmp=catalogue(tmp_path))
    assert r["T9999"]["lifecycle"] == "INVALID" and r["T9999"]["confidence"] == "Low"
    assert r["T1086"]["lifecycle"] == "REVOKED -> T1059.001" and r["T1086"]["confidence"] == "Low"
    assert r["T1064"]["lifecycle"] == "DEPRECATED"


def test_high_needs_named_variant_and_verbatim_quote(tmp_path):
    q = "The pasted command started PowerShell, which installed an MSI package silently."
    r = run([m("T1059.001", q)], tmp=catalogue(tmp_path))["T1059.001"]
    assert r["sub_technique"] == "named: powershell" and r["quote"] == "verbatim"
    assert r["confidence"] == "High"


def test_sibling_discriminator_and_prefix_match(tmp_path):
    q = "The fake CAPTCHA instructed the visitor to paste a command into the Run dialog."
    r = run([m("T1204.004", q)], tmp=catalogue(tmp_path))["T1204.004"]
    assert r["sub_technique"] == "named: paste"      # "copy" and "paste" separate it; "malicious" is shared
    assert r["confidence"] == "High"


def test_sub_technique_over_reach(tmp_path):
    q = "The pasted command started PowerShell, which installed an MSI package silently."
    r = run([m("T1059.007", q)], tmp=catalogue(tmp_path))["T1059.007"]
    assert r["sub_technique"] == "NOT NAMED: use T1059" and r["confidence"] == "Moderate"


def test_paraphrase_is_not_verbatim(tmp_path):
    r = run([m("T1059.001", "PowerShell was used to install the payload.")], tmp=catalogue(tmp_path))
    assert r["T1059.001"]["quote"] == "NOT IN SOURCE" and r["T1059.001"]["confidence"] == "Moderate"


def test_no_source_caps_at_moderate(tmp_path):
    r = run([m("T1059.001", "started PowerShell")], source=None, tmp=catalogue(tmp_path))["T1059.001"]
    assert r["quote"] == "not checked" and r["confidence"] == "Moderate"


def test_cli_with_csv_and_navigator(tmp_path, capsys):
    cat = catalogue(tmp_path)
    maps = tmp_path / "maps.csv"
    with open(maps, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["technique_id", "evidence"])
        w.writerow(["T1204.004", "The fake CAPTCHA instructed the visitor to paste a command into the Run dialog."])
        w.writerow(["T1086", ""])
    src = tmp_path / "report.txt"
    src.write_text(SOURCE, encoding="utf-8")
    nav = tmp_path / "layer.json"
    aa.main(["--catalogue", str(cat), "--mappings", str(maps), "--source", str(src), "--navigator", str(nav)])
    out = capsys.readouterr().out
    assert "ATT&CK 19.0" in out and "REVOKED -> T1059.001" in out and "High 1, Moderate 0, Low 1" in out
    layer = json.loads(nav.read_text(encoding="utf-8"))
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1204.004"]   # Low is left off the layer


def test_bundle_input(tmp_path):
    bundle = tmp_path / "b.json"
    bundle.write_text(json.dumps({"type": "bundle", "objects": [
        {"type": "attack-pattern", "name": "Paste and run", "description": "paste a command into the Run dialog",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1204.004"}]}]}), encoding="utf-8")
    rows = aa.load_mappings(bundle_path=bundle)
    assert rows == [{"tid": "T1204.004", "evidence": "paste a command into the Run dialog", "label": "Paste and run"}]


def test_revocation_chain_ends_at_a_current_technique(tmp_path):
    r = run([m("T1073")], tmp=catalogue(tmp_path))["T1073"]
    assert r["lifecycle"] == "REVOKED -> T1574.001 (via T1574.002)"


def test_revoked_siblings_do_not_hide_the_discriminator(tmp_path):
    src = SOURCE + "\nThe binary loads the malicious DLL from its own folder."
    r = run([m("T1574.001", "The binary loads the malicious DLL from its own folder.")], source=src,
            tmp=catalogue(tmp_path))["T1574.001"]
    assert r["sub_technique"] == "named: dll" and r["confidence"] == "High"   # 'DLL Side-Loading' is revoked


def test_no_discriminator_caps_confidence(tmp_path):
    src = "An example thing happened on the host."
    r = run([m("T1999.001", "An example thing happened")], source=src, tmp=catalogue(tmp_path))["T1999.001"]
    assert r["sub_technique"].startswith("not checkable") and r["confidence"] == "Moderate"
    assert r["why"] == "sub-technique not checkable"


def test_short_or_partial_evidence_is_not_verbatim(tmp_path):
    r = run([m("T1059", "Run"), m("T1059.001", "  "), m("T1204", "aste a comm")], tmp=catalogue(tmp_path))
    assert all(r[t]["quote"] == "NOT IN SOURCE" for t in ("T1059", "T1059.001", "T1204"))


def test_csv_with_bom_and_lower_case_ids(tmp_path, capsys):
    maps = tmp_path / "maps.csv"
    maps.write_text("technique_id,evidence\nt1086,\n", encoding="utf-8-sig")
    aa.main(["--catalogue", str(catalogue(tmp_path)), "--mappings", str(maps)])
    assert "REVOKED -> T1059.001" in capsys.readouterr().out


def test_short_discriminator_needs_the_whole_word(tmp_path):
    cat = json.loads(json.dumps(CATALOGUE))
    cat["objects"] += [technique(18, "T1053", "Scheduled Task/Job"), technique(19, "T1053.002", "At"),
                       technique(20, "T1053.005", "Scheduled Task")]
    p = tmp_path / "cat2.json"
    p.write_text(json.dumps(cat), encoding="utf-8")
    src = "The attacker created a task that ran every hour."
    r = run([m("T1053.002", "The attacker created a task that ran every hour.")], source=src, tmp=p)["T1053.002"]
    assert r["sub_technique"].startswith("NOT NAMED") and r["confidence"] == "Moderate"
