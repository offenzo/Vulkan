"""Alias de compatibilidade do módulo core.reflection_check."""
import sys
import reflection_check as _implementation

sys.modules[__name__] = _implementation
