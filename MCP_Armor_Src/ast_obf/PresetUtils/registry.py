# -*- coding: utf-8 -*-
"""AST-only presets; 81 generated combinations, not 81 VM engines."""
import copy
import itertools
from MCP_Armor_Src.ast_obf.PresetUtils.dead_presets import DEAD_PRESET_NAMES

DEFAULTS = dict(string_table=False, string_cross_key=False, semantic_replace=False, semantic_ratio=50, semantic_limit=128,
                dead_code=False, dead_code_preset='classic', dead_code_blocks=2, dead_code_width=3,
                dead_code_budget=2048, reference_writes=False, reference_limit=256,
                reference_variants=3)
BOUNDS = dict(semantic_ratio=(0, 100), semantic_limit=(0, 4096),
              dead_code_blocks=(0, 12), dead_code_width=(1, 8),
              dead_code_budget=(0, 8192), reference_limit=(0, 4096),
              reference_variants=(2, 6))
HOT_PATTERNS = ('On*', '*Tick*', '*Update*', '*Timer*', '*Frame*', '*Render*',
                'Listen*', 'Notify*', '__*__')


def _preset(ratio, blocks, width, vm_ratio):
    values = dict(DEFAULTS)
    values.update(semantic_replace=True, semantic_ratio=ratio, dead_code=True,
                  dead_code_blocks=blocks, dead_code_width=width,
                  vm_extension=True, vm_ratio=vm_ratio, vm_min_ops=4,
                  vm_max_ops=240, vm_max_functions=24, vm_dialects=2,
                  vm_allow_loops=True)
    return values


PRESETS = {'none': {}, 'fast': _preset(25, 1, 2, 10),
           'balanced': _preset(50, 2, 3, 25),
           'strong': _preset(75, 4, 4, 50),
           'furious': _preset(100, 8, 8, 85)}
for name in ('balanced', 'strong', 'furious'):
    PRESETS[name].update(string_table=True, string_xor=True, string_split=True, constant_pool=True,
                         linearize_calls=True, schedule=True)
PRESETS['furious'].update(constant_rewrite=True, reference_obf=True,
                          reference_writes=True, reference_limit=512, reference_obf_ratio=85)
PRESETS['fast'].update(vm_extension=False, dead_code_budget=512)
PRESETS['strong'].update(dead_code_budget=4096, vm_dialects=4)
PRESETS['furious'].update(dead_code_preset='storm', semantic_limit=512, dead_code_budget=8192,
                          vm_max_functions=48, vm_max_ops=600, vm_dialects=4)
# Four independent 3-level axes: semantic density, dead blocks, dead width,
# VM selection ratio. IDs and contents are deterministic across processes.
for index, axes in enumerate(itertools.product((25, 60, 100), (1, 3, 6),
                                                (2, 4, 6), (15, 40, 70)), 1):
    PRESETS['mix-%02d' % index] = _preset(*axes)
PRESET_NAMES = tuple(['none', 'fast', 'balanced', 'strong', 'furious'] +
                     ['mix-%02d' % i for i in range(1, 82)])


def get_preset(name):
    if name not in PRESETS:
        raise ValueError('unknown AST preset: %s' % name)
    return copy.deepcopy(PRESETS[name])


def normalize(values):
    result = dict(DEFAULTS)
    for key in DEFAULTS:
        if key in values and values[key] is not None:
            result[key] = values[key]
    if result['dead_code_preset'] not in DEAD_PRESET_NAMES:raise ValueError('unknown AST dead-code preset')
    for key, bounds in BOUNDS.items():
        value = result[key]
        if isinstance(value, bool) or int(value) != value or not bounds[0] <= int(value) <= bounds[1]:
            raise ValueError('%s must be an integer in %s' % (key, bounds))
        result[key] = int(value)
    for key in ('string_table', 'string_cross_key', 'semantic_replace', 'dead_code', 'reference_writes'):
        if not isinstance(result[key], bool):
            raise ValueError('%s must be a boolean' % key)
    return result


def expand_args(args):
    """Copy args; explicit CLI/YAML values always beat preset defaults."""
    result = copy.copy(args)
    preset = get_preset(getattr(args, 'ast_preset', 'none'))
    explicit = getattr(args, '_provided_options', set())
    for key, value in preset.items():
        if key in ('vm_extension','vm_ir','vm_full') and 'source_vm' in explicit and not args.source_vm:
            continue
        dest = 'source_' + key
        if dest not in explicit:
            setattr(result, dest, value)
    values = {key: getattr(result, 'source_' + key, None) for key in DEFAULTS}
    result.ast_advanced = normalize(values)
    return result
