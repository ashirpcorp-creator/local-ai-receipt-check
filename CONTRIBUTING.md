# Contributing

1. Explain the expected behavior and a synthetic example in an issue or PR.
2. Add a Python unittest that fails before the change.
3. Keep the checker read-only and dependency-free. Never add model credentials, network requests, or private log samples.
4. Run `python -m unittest -v` and include the result. The maintainer should independently review any changes.

Report security issues through GitHub's private vulnerability reporting if enabled; otherwise open a non-sensitive issue requesting a private contact method. Do not publish exploit details or secrets.
