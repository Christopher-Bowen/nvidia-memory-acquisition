PYTHON ?= python3

.PHONY: test check harness sdist
test:
	$(PYTHON) -m pytest

check:
	$(PYTHON) tools/verify_import.py
	$(PYTHON) -m compileall -q nvf_acquisition tools tests
	$(PYTHON) -m pytest

harness:
	$(MAKE) -C tools/acquire/rmread harness

sdist:
	$(PYTHON) -m build --sdist
