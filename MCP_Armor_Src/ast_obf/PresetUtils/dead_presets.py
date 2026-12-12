# -*- coding: utf-8 -*-
"""Compatibility exports for the concrete dead-code template catalog."""
from MCP_Armor_Src.ast_obf.PresetUtils.dead_code_templates import (
    DEAD_CODE_TEMPLATE_NAMES,
    DEAD_CODE_TEMPLATES,
    LEGACY_DEAD_PRESETS,
)

DEAD_PRESETS = dict((name, (name,)) for name in DEAD_CODE_TEMPLATE_NAMES)
DEAD_PRESETS.update(LEGACY_DEAD_PRESETS)
DEAD_PRESET_NAMES = tuple(sorted(DEAD_PRESETS))
