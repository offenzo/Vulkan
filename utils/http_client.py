"""Alias de compatibilidade do módulo utils.http_client."""
import sys
import http_client as _implementation

sys.modules[__name__] = _implementation
