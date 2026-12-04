"""Alias de compatibilidade do módulo core.models."""
import sys
import models as _implementation

sys.modules[__name__] = _implementation
