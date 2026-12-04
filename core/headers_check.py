"""Alias de compatibilidade do módulo core.headers_check."""
import sys
import headers_check as _implementation

sys.modules[__name__] = _implementation
