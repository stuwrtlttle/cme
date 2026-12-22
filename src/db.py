"""CME Database layer — SQLite storage for the Common Mitigation Enumeration taxonomy."""

import json
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).parent.parent / "data" / "cme.db"


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or DEFAULT_DB_PATH
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS functions (
            function_id     TEXT PRIMARY KEY,
            name            TEXT NOT NULL,
            description     TEXT NOT NULL,
            category_id     TEXT NOT NULL,
            control_layer   TEXT NOT NULL CHECK(control_layer IN ('Network','OS/Kernel','Application','Data','Identity')),
            d3fend_technique_id   TEXT,
            d3fend_technique_name TEXT
        );

        CREATE TABLE IF NOT EXISTS cme_entries (
            cme_id          TEXT PRIMARY KEY,
            control_name    TEXT NOT NULL,
            description     TEXT NOT NULL,
            tactic          TEXT NOT NULL CHECK(tactic IN ('Harden','Isolate','Detect','Evict','Restore')),
            category        TEXT NOT NULL,
            category_id     TEXT NOT NULL,
            function_id     TEXT REFERENCES functions(function_id),
            control_layer   TEXT CHECK(control_layer IN ('Network','OS/Kernel','Application','Data','Identity')),
            effect_mode     TEXT NOT NULL CHECK(effect_mode IN ('preventive','detective','corrective')),
            evidence_state  TEXT NOT NULL CHECK(evidence_state IN ('deterministic','quantified','unquantified')),
            efficacy_json   TEXT,
            attenuation_type TEXT DEFAULT 'deterministic' CHECK(attenuation_type IN ('deterministic','probabilistic')),
            confidence      TEXT CHECK(confidence IN ('High','Medium','Low')),
            platforms_json  TEXT,   -- JSON array
            d3fend_technique_id   TEXT,
            d3fend_technique_name TEXT,
            cve_schema_version    TEXT,
            cve_affected_json     TEXT   -- JSON array, CVE 5.x affected[] shape
        );

        CREATE TABLE IF NOT EXISTS cvss_vector_impacts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id      TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            metric      TEXT NOT NULL CHECK(metric IN ('AV','AC','PR','UI','S','C','I','A')),
            from_value  TEXT NOT NULL,
            to_value    TEXT NOT NULL,
            rationale   TEXT,
            probability     REAL,
            evidence_basis  TEXT,
            conditions_json TEXT    -- JSON array of strings
        );

        CREATE TABLE IF NOT EXISTS cwe_relationships (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id  TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            cwe_id  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS relationships (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id              TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            target_namespace    TEXT NOT NULL,
            target_id           TEXT NOT NULL,
            relationship_type   TEXT NOT NULL,
            method              TEXT,
            properties_json     TEXT,
            rationale           TEXT,
            evidence_state      TEXT
        );

        CREATE TABLE IF NOT EXISTS framework_bindings (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id              TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            namespace           TEXT NOT NULL,
            version             TEXT,
            identifier          TEXT NOT NULL,
            value               TEXT,
            relationship_type   TEXT NOT NULL,
            rationale           TEXT,
            conditions_json     TEXT,
            evidence_basis      TEXT
        );

        CREATE TABLE IF NOT EXISTS verification_commands (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id      TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            method      TEXT,
            command     TEXT NOT NULL,
            expected    TEXT NOT NULL,
            platform    TEXT DEFAULT 'linux'
        );

        CREATE TABLE IF NOT EXISTS scf_identifiers (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id  TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            scf_id  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS references_ (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id  TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            source  TEXT NOT NULL,
            url     TEXT,
            section TEXT
        );

        CREATE TABLE IF NOT EXISTS remediation_variants (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            cme_id          TEXT NOT NULL REFERENCES cme_entries(cme_id) ON DELETE CASCADE,
            variant_id      TEXT NOT NULL,
            name            TEXT NOT NULL,
            platform        TEXT NOT NULL,
            precondition    TEXT,
            verify          TEXT,
            references_json TEXT,
            verification_json TEXT,
            variant_order   INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS remediation_steps (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            variant_db_id   INTEGER NOT NULL REFERENCES remediation_variants(id) ON DELETE CASCADE,
            cme_id          TEXT NOT NULL,
            step_order      INTEGER NOT NULL,
            description     TEXT,
            command         TEXT NOT NULL,
            idempotent      BOOLEAN NOT NULL DEFAULT 0,
            requires_restart TEXT NOT NULL DEFAULT 'none',
            reversible      BOOLEAN NOT NULL DEFAULT 1,
            undo            TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_entries_tactic ON cme_entries(tactic);
        CREATE INDEX IF NOT EXISTS idx_entries_layer ON cme_entries(control_layer);
        CREATE INDEX IF NOT EXISTS idx_entries_category ON cme_entries(category);
        CREATE INDEX IF NOT EXISTS idx_entries_category_id ON cme_entries(category_id);
        CREATE INDEX IF NOT EXISTS idx_entries_function ON cme_entries(function_id);
        CREATE INDEX IF NOT EXISTS idx_entries_attenuation ON cme_entries(attenuation_type);
        CREATE INDEX IF NOT EXISTS idx_entries_evidence_state ON cme_entries(evidence_state);
        CREATE INDEX IF NOT EXISTS idx_cvss_cme ON cvss_vector_impacts(cme_id);
        CREATE INDEX IF NOT EXISTS idx_cwe_cme ON cwe_relationships(cme_id);
        CREATE INDEX IF NOT EXISTS idx_cwe_id ON cwe_relationships(cwe_id);
        CREATE INDEX IF NOT EXISTS idx_relationships_target ON relationships(target_namespace, target_id);
        CREATE INDEX IF NOT EXISTS idx_bindings_namespace ON framework_bindings(namespace, identifier);
        CREATE INDEX IF NOT EXISTS idx_scf_cme ON scf_identifiers(cme_id);
        CREATE INDEX IF NOT EXISTS idx_scf_id ON scf_identifiers(scf_id);
        CREATE INDEX IF NOT EXISTS idx_remediation_cme ON remediation_variants(cme_id);
        CREATE INDEX IF NOT EXISTS idx_remediation_steps_variant ON remediation_steps(variant_db_id);
    """)
    mitigation_columns = {row["name"] for row in conn.execute("PRAGMA table_info(remediation_variants)")}
    if "verification_json" not in mitigation_columns:
        conn.execute("ALTER TABLE remediation_variants ADD COLUMN verification_json TEXT")
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(cme_entries)")}
    for name, definition in {
        "effect_mode": "TEXT",
        "evidence_state": "TEXT",
        "efficacy_json": "TEXT",
    }.items():
        if name not in columns:
            conn.execute(f"ALTER TABLE cme_entries ADD COLUMN {name} {definition}")
    conn.execute(
        """UPDATE cme_entries
           SET effect_mode = COALESCE(effect_mode, CASE
               WHEN tactic = 'Detect' THEN 'detective'
               WHEN tactic IN ('Evict', 'Restore') THEN 'corrective'
               ELSE 'preventive' END),
               evidence_state = COALESCE(evidence_state, 'unquantified'),
               efficacy_json = COALESCE(efficacy_json, '{"conditions":["Legacy database row migrated pending evidence review."]}')"""
    )


def insert_function(conn: sqlite3.Connection, function_id: str, func: dict) -> None:
    conn.execute(
        """INSERT OR REPLACE INTO functions
           (function_id, name, description, category_id, control_layer,
            d3fend_technique_id, d3fend_technique_name)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            function_id,
            func["name"],
            func["description"],
            func["category_id"],
            func["control_layer"],
            func.get("d3fend_mapping", {}).get("technique_id"),
            func.get("d3fend_mapping", {}).get("technique_name"),
        ),
    )


def insert_entry(conn: sqlite3.Connection, entry: dict) -> None:
    if "known_mitigations" in entry and "remediation" in entry:
        raise ValueError("Entry cannot contain both known_mitigations and the legacy remediation field")
    conn.execute(
        """INSERT OR REPLACE INTO cme_entries
           (cme_id, control_name, description, tactic, category, category_id,
            function_id, control_layer, effect_mode, evidence_state, efficacy_json, attenuation_type,
            confidence, platforms_json, d3fend_technique_id, d3fend_technique_name,
            cve_schema_version, cve_affected_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            entry["cme_id"],
            entry["control_name"],
            entry["description"],
            entry["tactic"],
            entry["category"],
            entry["category_id"],
            entry.get("function_id"),
            entry.get("control_layer"),
            entry["effect_mode"],
            entry["evidence_state"],
            json.dumps(entry.get("efficacy")) if entry.get("efficacy") else None,
            entry.get("attenuation_type"),
            entry.get("confidence"),
            json.dumps(entry.get("platforms", [])),
            entry.get("d3fend_mapping", {}).get("technique_id"),
            entry.get("d3fend_mapping", {}).get("technique_name"),
            entry.get("cve_schema_version"),
            json.dumps(entry["cve_affected"]) if entry.get("cve_affected") else None,
        ),
    )

    # Clear child rows for upsert
    for table in ("remediation_steps", "remediation_variants", "cvss_vector_impacts", "cwe_relationships",
                  "relationships", "framework_bindings", "scf_identifiers", "verification_commands", "references_"):
        conn.execute(f"DELETE FROM {table} WHERE cme_id = ?", (entry["cme_id"],))

    for impact in entry.get("cvss_vector_impacts", []):
        conn.execute(
            """INSERT INTO cvss_vector_impacts
               (cme_id, metric, from_value, to_value, rationale, probability, evidence_basis, conditions_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                entry["cme_id"], impact["metric"], impact["from"], impact["to"],
                impact.get("rationale"), impact.get("probability"),
                impact.get("evidence_basis"),
                json.dumps(impact["conditions"]) if impact.get("conditions") else None,
            ),
        )

    for cwe in entry.get("cwe_relationships", []):
        conn.execute(
            "INSERT INTO cwe_relationships (cme_id, cwe_id) VALUES (?, ?)",
            (entry["cme_id"], cwe),
        )

    for relationship in entry.get("relationships", []):
        conn.execute(
            """INSERT INTO relationships
               (cme_id, target_namespace, target_id, relationship_type, method, properties_json, rationale, evidence_state)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (entry["cme_id"], relationship["target_namespace"], relationship["target_id"],
             relationship["relationship_type"], relationship.get("method"),
             json.dumps(relationship["properties"]) if relationship.get("properties") else None,
             relationship.get("rationale"), relationship.get("evidence_state")),
        )

    for binding in entry.get("framework_bindings", []):
        conn.execute(
            """INSERT INTO framework_bindings
               (cme_id, namespace, version, identifier, value, relationship_type, rationale, conditions_json, evidence_basis)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (entry["cme_id"], binding["namespace"], binding.get("version"), binding["identifier"],
             binding.get("value"), binding["relationship_type"], binding.get("rationale"),
             json.dumps(binding["conditions"]) if binding.get("conditions") else None,
             binding.get("evidence_basis")),
        )

    verification = entry.get("verification", {})
    method = verification.get("method")
    for cmd in verification.get("commands", []):
        conn.execute(
            """INSERT INTO verification_commands (cme_id, method, command, expected, platform)
               VALUES (?, ?, ?, ?, ?)""",
            (entry["cme_id"], method, cmd["command"], cmd["expected"], cmd.get("platform", "linux")),
        )

    for scf in entry.get("scf_identifiers", []):
        conn.execute(
            "INSERT INTO scf_identifiers (cme_id, scf_id) VALUES (?, ?)",
            (entry["cme_id"], scf),
        )

    for ref in entry.get("references", []):
        conn.execute(
            "INSERT INTO references_ (cme_id, source, url, section) VALUES (?, ?, ?, ?)",
            (entry["cme_id"], ref["source"], ref.get("url"), ref.get("section")),
        )

    for vi, variant in enumerate(entry.get("known_mitigations", entry.get("remediation", []))):
        cursor = conn.execute(
            """INSERT INTO remediation_variants
               (cme_id, variant_id, name, platform, precondition, verify, references_json, verification_json, variant_order)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (entry["cme_id"], variant["id"], variant["name"], variant["platform"],
             variant.get("precondition"), variant.get("verify"),
             json.dumps(variant["references"]) if variant.get("references") else None,
             json.dumps(variant["verification"]) if variant.get("verification") else None, vi),
        )
        variant_db_id = cursor.lastrowid
        for si, step in enumerate(variant.get("steps", [])):
            conn.execute(
                """INSERT INTO remediation_steps
                   (variant_db_id, cme_id, step_order, description, command,
                    idempotent, requires_restart, reversible, undo)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (variant_db_id, entry["cme_id"], si, step.get("description"),
                 step["command"], step.get("idempotent", False),
                 step.get("requires_restart", "none"), step.get("reversible", True),
                 step.get("undo")),
            )


def _hydrate_impact(r) -> dict:
    impact = {"metric": r["metric"], "from": r["from_value"], "to": r["to_value"], "rationale": r["rationale"]}
    if r["probability"] is not None:
        impact["probability"] = r["probability"]
    if r["evidence_basis"]:
        impact["evidence_basis"] = r["evidence_basis"]
    if r["conditions_json"]:
        impact["conditions"] = json.loads(r["conditions_json"])
    return impact


# --- Query helpers ---

def get_entry(conn: sqlite3.Connection, cme_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM cme_entries WHERE cme_id = ?", (cme_id,)).fetchone()
    if not row:
        return None
    return _hydrate(conn, dict(row))


def search_entries(
    conn: sqlite3.Connection,
    *,
    tactic: str | None = None,
    category: str | None = None,
    control_layer: str | None = None,
    keyword: str | None = None,
) -> list[dict]:
    clauses = []
    params: list = []
    if tactic:
        clauses.append("tactic = ?")
        params.append(tactic)
    if category:
        clauses.append("category = ?")
        params.append(category)
    if control_layer:
        clauses.append("control_layer = ?")
        params.append(control_layer)
    if keyword:
        clauses.append("(control_name LIKE ? OR description LIKE ?)")
        params.extend([f"%{keyword}%", f"%{keyword}%"])

    where = " AND ".join(clauses) if clauses else "1=1"
    rows = conn.execute(f"SELECT * FROM cme_entries WHERE {where} ORDER BY cme_id", params).fetchall()
    return [_hydrate(conn, dict(r)) for r in rows]


def get_mitigations_for_cwe(conn: sqlite3.Connection, cwe_id: str) -> list[dict]:
    rows = conn.execute(
        """SELECT e.* FROM cme_entries e
           JOIN cwe_relationships c ON e.cme_id = c.cme_id
           WHERE c.cwe_id = ?
           ORDER BY e.cme_id""",
        (cwe_id,),
    ).fetchall()
    return [_hydrate(conn, dict(r)) for r in rows]


def get_attenuation_for_cve(
    conn: sqlite3.Connection,
    active_cme_ids: list[str],
) -> list[dict]:
    """Given a list of active CME-IDs, return all CVSS vector impacts."""
    if not active_cme_ids:
        return []
    placeholders = ",".join("?" for _ in active_cme_ids)
    rows = conn.execute(
        f"""SELECT e.cme_id, e.control_name, e.evidence_state,
                   v.metric, v.from_value, v.to_value, v.rationale,
                   v.probability, v.evidence_basis, v.conditions_json
            FROM cme_entries e
            JOIN cvss_vector_impacts v ON e.cme_id = v.cme_id
            WHERE e.cme_id IN ({placeholders})
            ORDER BY e.cme_id, v.metric""",
        active_cme_ids,
    ).fetchall()
    results = []
    for r in rows:
        row = dict(r)
        if row.get("conditions_json"):
            row["conditions"] = json.loads(row.pop("conditions_json"))
        else:
            row.pop("conditions_json", None)
        results.append(row)
    return results


def list_tactics(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT tactic, COUNT(*) as count FROM cme_entries GROUP BY tactic ORDER BY tactic"
    ).fetchall()
    return [dict(r) for r in rows]


def list_categories(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        """SELECT tactic, category, control_layer, COUNT(*) as count
           FROM cme_entries GROUP BY tactic, category, control_layer
           ORDER BY tactic, category"""
    ).fetchall()
    return [dict(r) for r in rows]


def get_mitigations_for_vector(
    conn: sqlite3.Connection,
    metric_pairs: list[tuple[str, str]],
) -> list[dict]:
    """Find CME entries whose CVSS impacts match any of the given (metric, value) pairs."""
    if not metric_pairs:
        return []
    clauses = []
    params: list[str] = []
    for metric, value in metric_pairs:
        clauses.append("(v.metric = ? AND v.from_value = ?)")
        params.extend([metric, value])
    where = " OR ".join(clauses)
    rows = conn.execute(
        f"""SELECT DISTINCT e.*, v.metric AS matched_metric,
                   v.from_value, v.to_value, v.rationale AS impact_rationale
            FROM cme_entries e
            JOIN cvss_vector_impacts v ON e.cme_id = v.cme_id
            WHERE {where}
            ORDER BY v.metric, e.cme_id""",
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def get_coverage_summary(conn: sqlite3.Connection) -> dict:
    """Return a summary of CWE and CVSS metric coverage across all CME entries."""
    cwe_rows = conn.execute(
        """SELECT cwe_id, COUNT(DISTINCT cme_id) as entry_count
           FROM cwe_relationships GROUP BY cwe_id ORDER BY entry_count DESC"""
    ).fetchall()

    cvss_rows = conn.execute(
        """SELECT metric, from_value, to_value, COUNT(DISTINCT cme_id) as entry_count
           FROM cvss_vector_impacts GROUP BY metric, from_value, to_value
           ORDER BY metric, from_value"""
    ).fetchall()

    total = conn.execute("SELECT COUNT(*) as count FROM cme_entries").fetchone()

    return {
        "total_entries": total["count"],
        "cwe_coverage": [dict(r) for r in cwe_rows],
        "cvss_coverage": [dict(r) for r in cvss_rows],
    }


def get_function(conn: sqlite3.Connection, function_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM functions WHERE function_id = ?", (function_id,)).fetchone()
    if not row:
        return None
    func = dict(row)
    if func.get("d3fend_technique_id"):
        func["d3fend_mapping"] = {
            "technique_id": func.pop("d3fend_technique_id"),
            "technique_name": func.pop("d3fend_technique_name"),
        }
    else:
        func.pop("d3fend_technique_id", None)
        func.pop("d3fend_technique_name", None)
    return func


def list_functions(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute("SELECT * FROM functions ORDER BY function_id").fetchall()
    result = []
    for row in rows:
        func = dict(row)
        if func.get("d3fend_technique_id"):
            func["d3fend_mapping"] = {
                "technique_id": func.pop("d3fend_technique_id"),
                "technique_name": func.pop("d3fend_technique_name"),
            }
        else:
            func.pop("d3fend_technique_id", None)
            func.pop("d3fend_technique_name", None)
        result.append(func)
    return result


def get_mitigations_for_scf(conn: sqlite3.Connection, scf_id: str) -> list[dict]:
    """Find CME entries mapped to an SCF identifier or domain prefix."""
    if "-" in scf_id:
        rows = conn.execute(
            """SELECT DISTINCT e.* FROM cme_entries e
               JOIN scf_identifiers s ON e.cme_id = s.cme_id
               WHERE s.scf_id = ?
               ORDER BY e.cme_id""",
            (scf_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT DISTINCT e.* FROM cme_entries e
               JOIN scf_identifiers s ON e.cme_id = s.cme_id
               WHERE s.scf_id LIKE ?
               ORDER BY e.cme_id""",
            (f"{scf_id}-%",),
        ).fetchall()
    return [_hydrate(conn, dict(r)) for r in rows]


def get_entries_with_cve_affected(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        """SELECT * FROM cme_entries
           WHERE cve_affected_json IS NOT NULL
           ORDER BY cme_id"""
    ).fetchall()
    return [_hydrate(conn, dict(r)) for r in rows]


def _hydrate(conn: sqlite3.Connection, entry: dict) -> dict:
    cme_id = entry["cme_id"]
    entry["platforms"] = json.loads(entry.pop("platforms_json") or "[]")
    efficacy_raw = entry.pop("efficacy_json", None)
    if efficacy_raw:
        entry["efficacy"] = json.loads(efficacy_raw)

    cve_affected_raw = entry.pop("cve_affected_json", None)
    if cve_affected_raw:
        entry["cve_affected"] = json.loads(cve_affected_raw)
    schema_version = entry.pop("cve_schema_version", None)
    if schema_version:
        entry["cve_schema_version"] = schema_version

    if entry.get("d3fend_technique_id"):
        entry["d3fend_mapping"] = {
            "technique_id": entry.pop("d3fend_technique_id"),
            "technique_name": entry.pop("d3fend_technique_name"),
        }
    else:
        entry.pop("d3fend_technique_id", None)
        entry.pop("d3fend_technique_name", None)

    impacts = conn.execute(
        """SELECT metric, from_value, to_value, rationale, probability, evidence_basis, conditions_json
           FROM cvss_vector_impacts WHERE cme_id = ?""",
        (cme_id,),
    ).fetchall()
    entry["cvss_vector_impacts"] = [_hydrate_impact(r) for r in impacts]

    cwes = conn.execute("SELECT cwe_id FROM cwe_relationships WHERE cme_id = ?", (cme_id,)).fetchall()
    entry["cwe_relationships"] = [r["cwe_id"] for r in cwes]

    relationships = conn.execute(
        "SELECT target_namespace, target_id, relationship_type, method, properties_json, rationale, evidence_state FROM relationships WHERE cme_id = ?",
        (cme_id,),
    ).fetchall()
    if relationships:
        entry["relationships"] = [
            {**{k: r[k] for k in ("target_namespace", "target_id", "relationship_type", "method", "rationale", "evidence_state") if r[k] is not None},
             **({"properties": json.loads(r["properties_json"])} if r["properties_json"] else {})}
            for r in relationships
        ]

    bindings = conn.execute(
        "SELECT namespace, version, identifier, value, relationship_type, rationale, conditions_json, evidence_basis FROM framework_bindings WHERE cme_id = ?",
        (cme_id,),
    ).fetchall()
    if bindings:
        entry["framework_bindings"] = [
            {**{k: r[k] for k in ("namespace", "version", "identifier", "value", "relationship_type", "rationale", "evidence_basis") if r[k] is not None},
             **({"conditions": json.loads(r["conditions_json"])} if r["conditions_json"] else {})}
            for r in bindings
        ]

    scfs = conn.execute("SELECT scf_id FROM scf_identifiers WHERE cme_id = ?", (cme_id,)).fetchall()
    if scfs:
        entry["scf_identifiers"] = [r["scf_id"] for r in scfs]

    vcmds = conn.execute(
        "SELECT method, command, expected, platform FROM verification_commands WHERE cme_id = ?",
        (cme_id,),
    ).fetchall()
    if vcmds:
        entry["verification"] = {
            "method": vcmds[0]["method"],
            "commands": [{"command": r["command"], "expected": r["expected"], "platform": r["platform"]} for r in vcmds],
        }

    refs = conn.execute("SELECT source, url, section FROM references_ WHERE cme_id = ?", (cme_id,)).fetchall()
    if refs:
        entry["references"] = [dict(r) for r in refs]

    variant_rows = conn.execute(
        """SELECT id, variant_id, name, platform, precondition, verify, references_json, verification_json
           FROM remediation_variants WHERE cme_id = ? ORDER BY variant_order""",
        (cme_id,),
    ).fetchall()
    if variant_rows:
        remediation = []
        for vr in variant_rows:
            steps = conn.execute(
                """SELECT description, command, idempotent, requires_restart, reversible, undo
                   FROM remediation_steps WHERE variant_db_id = ? ORDER BY step_order""",
                (vr["id"],),
            ).fetchall()
            variant = {"id": vr["variant_id"], "name": vr["name"], "platform": vr["platform"],
                       "steps": []}
            if vr["precondition"]:
                variant["precondition"] = vr["precondition"]
            if vr["verify"]:
                variant["verify"] = vr["verify"]
            if vr["references_json"]:
                variant["references"] = json.loads(vr["references_json"])
            if vr["verification_json"]:
                variant["verification"] = json.loads(vr["verification_json"])
            for s in steps:
                step = {"command": s["command"], "idempotent": bool(s["idempotent"]),
                        "requires_restart": s["requires_restart"], "reversible": bool(s["reversible"])}
                if s["description"]:
                    step["description"] = s["description"]
                if s["undo"]:
                    step["undo"] = s["undo"]
                variant["steps"].append(step)
            remediation.append(variant)
        entry["known_mitigations"] = remediation

    return entry
