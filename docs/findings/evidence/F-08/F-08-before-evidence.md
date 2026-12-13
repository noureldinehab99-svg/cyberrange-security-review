# F-08 before-fix evidence index

The repository already contains the screenshot `docs/findings/evidence/E-06-search-ssti-49.png`. It records the harmless search expression `{{7*7}}` rendering as `49` on the vulnerable baseline. The screenshot is retained as the before-fix capture; it is not a new execution performed in this M6 change.

Additional code-derived paths are described in `docs/findings/F-08.md`. The after-fix result is established only when the F-08 regression tests pass in local pytest or GitHub Actions.
