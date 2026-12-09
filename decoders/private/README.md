# Private drop-in decoders

Extension point for passive decoders that should not be committed to the
repository, such as site-specific signatures or sensitive device types.

Any `*.py` module placed in this folder is imported automatically at startup
and its decoders self-register. A module that fails to import is skipped and
does not affect scanning.

Modules use the same contract as the community section of
`decoders/passive.py`:

```python
from decoders.registry import passive_decoder, mfg_payload

@passive_decoder(company_id="XXXX", name="Example Device")
def example_device(ctx):
    ...
```

Everything in this folder is gitignored except `__init__.py`, `.gitignore`
and this README, so modules placed here are not committed to this repository.
