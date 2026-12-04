"""Alias de compatibilidade do módulo utils.validators."""
import sys
import validators as _implementation

sys.modules[__name__] = _implementation
