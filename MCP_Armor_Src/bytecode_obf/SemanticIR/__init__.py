# -*- coding: utf-8 -*-
"""Typed, bounded integer-expression synthesis and native-bytecode adapters."""

FEATURES = ('synthesis', 'value_shares', 'dependency_weave', 'region_grammar')


def enabled(config):
    return any(config.get(name, False) for name in FEATURES)
