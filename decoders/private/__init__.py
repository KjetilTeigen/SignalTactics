# Namespace package for private, drop-in passive decoders.
#
# Any *.py module placed in this folder is imported automatically when the
# scanner loads (see decoders/passive.py: _load_private_decoders). Use it for
# site-specific or sensitive decoders that must NOT live in the public repo
# (e.g. medical devices under local data-governance rules).
#
# Everything here except this file, .gitignore and README.md is gitignored.
