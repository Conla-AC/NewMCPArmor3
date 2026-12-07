# -*- coding: utf-8 -*-
"""Version-neutral, per-output acceptance evidence; not a security score."""
import json
from MCP_Armor_Src.bytecode_obf.SemanticIR import enabled
from MCP_Armor_Src.utils.filesystem import write_file


def write_report(output, source, target, options, reports):
    config=getattr(options,'bytecode_hardening',{})
    if not enabled(config) and not config.get('selection_audit'):return
    rows=[row.get('semantic_ir',{}) for row in reports]
    committed=[row for row in rows if row.get('committed')]
    document=dict(version=1,target_python=target,source=source,output=output,
        audit_scope='bounded-local-integer-simplification-not-security-strength',
        functions=len(rows),committed_functions=len(committed),
        committed_sites=sum(row.get('sites',0) for row in committed),native=reports)
    write_file(output+'.hardening.json',json.dumps(document,sort_keys=True,indent=2))
