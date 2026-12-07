"""Alias de compatibilidade do módulo core.html_context."""
import sys
import html_context as _implementation

sys.modules[__name__] = _implementation
