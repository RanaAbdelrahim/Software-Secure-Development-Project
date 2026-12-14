Regression tests: one file per finding (`test_F00X_*.py`, `test_S02_*`, `test_S06_*`) plus `test_security_agent.py` for the review agent.
Each exploit test asserts the SECURE behaviour, so it fails on the vulnerable baseline and passes after the fix. Run with: `pytest -v`
