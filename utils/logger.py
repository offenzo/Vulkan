"""Alias de compatibilidade do módulo utils.logger."""
import sys
import logger as _implementation

sys.modules[__name__] = _implementation
