# Builds the documentation with KaTeX in the page header, so that the
# formulas in the doc comments and in docs/*.md are typeset.

FEATURES := yoloproofs

# Cargo runs rustdoc from the root of the workspace, not from this
# directory, so the path of the header has to be absolute.
KATEX_HEADER := $(CURDIR)/docs/assets/rustdoc-include-katex-header.html

# The public API.
doc:
	cargo rustdoc --features "$(FEATURES)" -- --html-in-header "$(KATEX_HEADER)"

# The same with the private items, which is where the notes are.
doc-internal:
	cargo rustdoc --features "$(FEATURES)" -- --html-in-header "$(KATEX_HEADER)" --document-private-items

.PHONY: doc doc-internal
