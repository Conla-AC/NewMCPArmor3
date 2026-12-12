# -*- coding: utf-8 -*-
"""Concrete, inert AST dead-code source templates.

Each entry selects both a control-flow skeleton and a payload expression
family. They are template IDs, not strength/mode labels. The false guard is
runtime-dependent enough to survive ordinary constant folding; bodies bind
no names and are unreachable.
"""

DEAD_CODE_TEMPLATES = {}
_SHAPES = (
    'branch', 'loop', 'nested_branch', 'elif_chain', 'loop_else',
    'try_except', 'try_finally', 'tuple_payload', 'dict_payload',
)
_GUARDS = ('xor_zero', 'mod_one', 'self_less', 'zero_mask')
_PAYLOADS = ('tuple_fault', 'list_fault', 'dict_fault', 'product_fault')

for _shape_index, _shape in enumerate(_SHAPES):
    for _guard in _GUARDS:
        for _payload in _PAYLOADS:
            _name = '%s_%s_%s' % (_shape, _guard, _payload)
            DEAD_CODE_TEMPLATES[_name] = {
                'shape': _shape_index,
                'guard': _guard,
                'payload': _payload,
            }

DEAD_CODE_TEMPLATE_NAMES = tuple(sorted(DEAD_CODE_TEMPLATES))

# Old config names remain accepted and map to explicit, concrete templates.
# New UI/configs should offer the DEAD_CODE_TEMPLATE_NAMES IDs directly.
LEGACY_DEAD_PRESETS = {
    'classic': ('branch_xor_zero_tuple_fault',),
    'branch': ('branch_mod_one_list_fault', 'nested_branch_self_less_dict_fault'),
    'loop': ('loop_xor_zero_product_fault', 'loop_else_zero_mask_tuple_fault'),
    'exception': ('try_except_mod_one_dict_fault', 'try_finally_xor_zero_list_fault'),
    'data': ('tuple_payload_self_less_product_fault', 'dict_payload_zero_mask_dict_fault'),
    'mixed': tuple(DEAD_CODE_TEMPLATE_NAMES[::3]),
    'storm': tuple(DEAD_CODE_TEMPLATE_NAMES),
}
