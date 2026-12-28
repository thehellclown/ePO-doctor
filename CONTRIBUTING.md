# Contributing

Start with a fictional reproduction and expected result. Changes to matching logic need a positive test, a negative test, and a primary reference or clear heuristic label. Follow [the engine guide](docs/engine.md). Keep all runtime features offline and read only. Run `python -m unittest discover -v` and `python -m epodoctor demo --out output-review`. Pytest can also discover the unittest cases. Review the resulting evidence. Document the tested OS and Python version. Check staged files for confidential data. Never submit customer samples.
