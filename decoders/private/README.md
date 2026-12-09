# Private drop-in decoders

Drop `*.py` modules here to add passive decoders that must not live in the
public repository (site-specific signatures, or sensitive device classes such
as medical equipment subject to local data-governance rules).

Each module uses the same contract as the community section of
`decoders/passive.py`:

```python
from decoders.registry import passive_decoder, mfg_payload

@passive_decoder(company_id="XXXX", name="My Device")
def my_device(ctx):
    ...
```

Modules here are imported automatically at startup and their decoders
self-register. A broken module is skipped, never crashing the scanner.

This folder is gitignored except for `__init__.py`, `.gitignore` and this
README, so your private modules stay local. Keep them in a separate private
repository and deploy them into this folder.
