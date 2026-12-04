"""Alias de compatibilidade do módulo core.runner."""
import sys
import runner as _implementation

sys.modules[__name__] = _implementation
