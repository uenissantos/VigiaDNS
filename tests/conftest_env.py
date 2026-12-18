"""Isola dados de teste em diretório temporário (deve ser importado ANTES de adblock.store)."""
import os
import tempfile

os.environ.setdefault('VIGIADNS_HOME', tempfile.mkdtemp(prefix='vigiadns-test-'))
