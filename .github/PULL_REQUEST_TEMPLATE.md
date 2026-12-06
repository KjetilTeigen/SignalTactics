<!-- Thanks for contributing to SignalTactics! -->

## What does this PR do?

<!-- A sentence or two. If it adds/updates a decoder, name the device(s). -->

## Type of change

- [ ] New decoder
- [ ] Decoder fix / improvement
- [ ] Core scanner change
- [ ] Docs
- [ ] Other

## Testing

- **Device(s) tested against:**
- **Platform:** <!-- Windows / Linux-WLANPi / macOS -->
- **Result:** <!-- what you saw on the radar / in the output -->

## Sample capture (for decoder PRs)

<!-- Paste a capture of YOUR OWN device only, so reviewers can see what this
     decodes. Filter it down to that one device; never paste a scan of a
     shared space (other people's devices). Redact the last octets of MACs:
     XX:XX:XX:**:**:**  If you decoded a state, show the bytes for each state
     (for example ON vs STANDBY), as hex_diff_analyzer.py shows them. -->

```text

```

## Checklist

- [ ] New passive decoders are in the COMMUNITY DECODERS section at the bottom of `decoders/passive.py`, with `Contributed by: @my-github-handle` in the docstring (GATT characteristics go in `decoders/BT_GATT.py`)
- [ ] A decoded state is reported as one `POWER:`, `STATUS:` or `MGMT:` tag, and only for byte values I have confirmed
- [ ] Decoders are pure (read `ctx`, write `ctx`, no I/O) and the library still loads: `python3 -c "import decoders.registry as r; print(len(r.registered()))"`
- [ ] No new runtime dependencies (or discussed first), no emoji in code
- [ ] The capture above is my own device only, with private identifiers redacted
- [ ] This change respects the project's responsible-use guidance
