SH := $(shell find . -name '*.sh' -not -path './output/*')
PY := $(shell find . -name '*.py' -not -path './output/*' -not -path '*/__pycache__/*')

.PHONY: check lint lint-sh lint-py test

check: lint test

lint: lint-sh lint-py

# -x follows sourced common.sh across module scripts
lint-sh:
	@if command -v shellcheck >/dev/null 2>&1; then \
		echo "shellcheck $(words $(SH)) script(s)..."; \
		shellcheck -x -S warning $(SH); \
	else \
		echo "shellcheck not installed, skipping"; \
	fi

lint-py:
	@if command -v ruff >/dev/null 2>&1; then \
		echo "ruff check..."; ruff check $(PY); \
	else \
		echo "ruff not installed, byte-compiling instead"; \
		python3 -m py_compile $(PY) && echo "  all python compiles"; \
	fi

test:
	@if command -v pytest >/dev/null 2>&1; then \
		pytest -q; \
	else \
		python3 -m pytest -q; \
	fi
