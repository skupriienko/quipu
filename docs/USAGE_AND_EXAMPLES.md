# Usage and Examples

See [`../examples/README.md`](../examples/README.md) for runnable Python scripts and [`EXAMPLES.md`](EXAMPLES.md) for wire-format recipes.

## Running the Python Examples

```bash
python examples/01_quickstart.py
python examples/02_real_world_pipeline.py
python examples/03_edge_cases_and_benchmark.py
```

## Using the Pure Safe Rust Worker

Build the release binary once:

```bash
cargo build --release --manifest-path rust/Cargo.toml
```

Python automatically detects `rust/target/release/quipu-rs` via `quipu.active_backend()`. To force the pure-Python fallback, set `QUIPU_DISABLE_RUST=1`.
