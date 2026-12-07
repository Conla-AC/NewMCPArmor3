# -*- coding: utf-8 -*-
"""Composable native 3.8 outer entry carriers (no Python 2 tuple parameters)."""
import random

OUTER_OPTIONS = (
    'outer_closure_vault', 'outer_tuple_gateway', 'outer_closure_index_mirage',
    'outer_generator_frame_mirage', 'outer_method_descriptor_mirage',
    'outer_defaults_dict_doppelganger', 'outer_dynamic_method',
    'outer_dynamic_class', 'outer_callable_proxy', 'outer_frame_namespace',
    'outer_generator_stages', 'outer_exception_state')


def dispatch_source(options):
    parts = ['_mcp_entry=_mcp_bootstrap']
    if getattr(options, 'outer_closure_vault', False):
        parts.append('''def _mcp_vault(_mcp_target):
    def _mcp_reveal(_mcp_scope):return _mcp_target(_mcp_scope)
    return _mcp_reveal
_mcp_entry=_mcp_vault(_mcp_entry)''')
    if getattr(options, 'outer_closure_index_mirage', False):
        slot = random.randrange(3)
        parts.append('''def _mcp_index_factory(_mcp_target):
    _mcp_left=(None,_mcp_target,None)
    _mcp_right=(len,repr,bytes)
    _mcp_mask=%d
    _mcp_route=(1^_mcp_mask,0^_mcp_mask)
    def _mcp_index_entry(_mcp_scope):
        _mcp_tables=(_mcp_left,_mcp_right)
        return _mcp_tables[_mcp_route[1]^_mcp_mask][_mcp_route[0]^_mcp_mask](_mcp_scope)
    return _mcp_index_entry
_mcp_entry=_mcp_index_factory(_mcp_entry)''' % (37 + slot))
    if getattr(options, 'outer_tuple_gateway', False):
        parts.append('''def _mcp_tuple_factory(_mcp_target):
    def _mcp_gateway(_mcp_packet):
        (_mcp_left,_mcp_right),(_mcp_fn,_mcp_scope)=_mcp_packet
        if (_mcp_left^_mcp_right)!=0x53:raise ValueError('invalid tuple gateway')
        return _mcp_fn(_mcp_scope)
    def _mcp_tuple_entry(_mcp_scope):return _mcp_gateway(((0x27,0x74),(_mcp_target,_mcp_scope)))
    return _mcp_tuple_entry
_mcp_entry=_mcp_tuple_factory(_mcp_entry)''')
    if getattr(options, 'outer_defaults_dict_doppelganger', False):
        parts.append('''def _mcp_defaults_factory(_mcp_target):
    def _mcp_default_entry(_mcp_scope,_mcp_slot=_mcp_target):
        return _mcp_default_entry.__defaults__[0](_mcp_scope)
    _mcp_default_entry.__dict__['decoy_slot']=repr
    return _mcp_default_entry
_mcp_entry=_mcp_defaults_factory(_mcp_entry)''')
    if getattr(options, 'outer_dynamic_method', False):
        parts.append('''def _mcp_method_factory(_mcp_target):
    _mcp_owner=type('MCP38MethodCarrier',(),{})()
    _mcp_owner.target=_mcp_target
    def _mcp_bound(self,_mcp_scope):return self.target(_mcp_scope)
    return __import__('types').MethodType(_mcp_bound,_mcp_owner)
_mcp_entry=_mcp_method_factory(_mcp_entry)''')
    if getattr(options, 'outer_dynamic_class', False):
        parts.append('''def _mcp_class_factory(_mcp_target):
    def _mcp_class_run(self,_mcp_scope):return _mcp_target(_mcp_scope)
    _mcp_class=type('MCP38DynamicCarrier',(),{'run':_mcp_class_run,'decoy':repr})
    return _mcp_class().run
_mcp_entry=_mcp_class_factory(_mcp_entry)''')
    if getattr(options, 'outer_method_descriptor_mirage', False):
        parts.append('''def _mcp_descriptor_factory(_mcp_target):
    def _mcp_descriptor_run(self,_mcp_scope):return _mcp_target(_mcp_scope)
    class _mcp_descriptor:
        decoy=repr
        def __get__(self,instance,owner):
            if instance is None:return self
            return __import__('types').MethodType(_mcp_descriptor_run,instance)
    _mcp_owner=type('MCP38DescriptorCarrier',(),{'run':_mcp_descriptor(),'decoy':bytes})
    return _mcp_owner().run
_mcp_entry=_mcp_descriptor_factory(_mcp_entry)''')
    if getattr(options, 'outer_callable_proxy', False):
        parts.append('''def _mcp_proxy_factory(_mcp_target):
    class _mcp_callable:
        def __call__(self,_mcp_scope):return _mcp_target(_mcp_scope)
    return _mcp_callable()
_mcp_entry=_mcp_proxy_factory(_mcp_entry)''')
    if getattr(options, 'outer_frame_namespace', False):
        parts.append('''def _mcp_frame_factory(_mcp_target):
    def _mcp_frame_entry(_mcp_scope):
        frame_scope_slot=_mcp_scope
        def _mcp_frame_relay():
            _mcp_frame=__import__('sys')._getframe(1)
            try:return _mcp_target(_mcp_frame.f_locals['frame_scope_slot'])
            finally:del _mcp_frame
        return _mcp_frame_relay()
    return _mcp_frame_entry
_mcp_entry=_mcp_frame_factory(_mcp_entry)''')
    if getattr(options, 'outer_generator_stages', False):
        parts.append('''def _mcp_stages_factory(_mcp_target):
    def _mcp_stages():
        _mcp_scope=yield _mcp_target
        yield _mcp_target(_mcp_scope)
    def _mcp_stages_entry(_mcp_scope):
        _mcp_gen=_mcp_stages()
        try:
            next(_mcp_gen)
            return _mcp_gen.send(_mcp_scope)
        finally:_mcp_gen.close()
    return _mcp_stages_entry
_mcp_entry=_mcp_stages_factory(_mcp_entry)''')
    if getattr(options, 'outer_generator_frame_mirage', False):
        parts.append('''def _mcp_genframe_factory(_mcp_target):
    def _mcp_carrier(_mcp_scope):
        frame_route_slot=(repr,(_mcp_target,_mcp_scope),bytes)
        _mcp_packet=yield None
        yield _mcp_packet[0](_mcp_packet[1])
    def _mcp_genframe_entry(_mcp_scope):
        _mcp_gen=_mcp_carrier(_mcp_scope)
        try:
            next(_mcp_gen)
            _mcp_packet=_mcp_gen.gi_frame.f_locals['frame_route_slot'][1]
            return _mcp_gen.send(_mcp_packet)
        finally:_mcp_gen.close()
    return _mcp_genframe_entry
_mcp_entry=_mcp_genframe_factory(_mcp_entry)''')
    if getattr(options, 'outer_exception_state', False):
        parts.append('''def _mcp_exception_factory(_mcp_target):
    class _mcp_state(Exception):pass
    def _mcp_exception_entry(_mcp_scope):
        try:raise _mcp_state((_mcp_target,_mcp_scope))
        except _mcp_state as _mcp_token:_mcp_packet=_mcp_token.args[0]
        return _mcp_packet[0](_mcp_packet[1])
    return _mcp_exception_entry
_mcp_entry=_mcp_exception_factory(_mcp_entry)''')
    parts.append('_mcp_entry(globals())\ndel _mcp_entry,_mcp_bootstrap')
    return '\n'.join(parts) + '\n'
