# -*- coding: utf-8 -*-
"""Named AST dead-code families, independent of overall strength."""
DEAD_PRESETS = {
    'classic': (0,1,2),
    'branch': (0,2,3),
    'loop': (1,4),
    'exception': (5,6),
    'data': (7,8),
    'mixed': tuple(range(9)),
    'storm': tuple(range(9)),
}
DEAD_PRESET_NAMES = ('classic','branch','loop','exception','data','mixed','storm')
