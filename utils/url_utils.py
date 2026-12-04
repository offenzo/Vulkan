"""Alias de compatibilidade do módulo utils.url_utils."""
import sys
import url_utils as _implementation

sys.modules[__name__] = _implementation
