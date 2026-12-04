"""Alias de compatibilidade do módulo core.scorer."""
import sys
import scorer as _implementation

sys.modules[__name__] = _implementation
